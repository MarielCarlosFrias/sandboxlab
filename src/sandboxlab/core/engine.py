"""Core engine: a single entry point run(request) -> Report.

Follows the 13-step flow of spec section 6. GUI, CLI and MCP are thin
clients over this function; the core never imports GUI code.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

from .. import probe
from ..backends import select_backend
from ..profiles.loader import get_profile
from . import config
from .errors import InternalError, InvalidRequestError, IsolationUnavailableError
from .models import Report, ReportIsolation, ReportRequest, RunRequest

_MAX_CPU_PERCENT = 95
_MAX_MEMORY_FRACTION = 0.75


def _apply_settings(req: RunRequest, settings) -> RunRequest:
    """Clamp the request to the effective settings (limits are NOT hardcoded).

    The user (or an AI agent) can change every limit in
    <config_dir>/settings.json; a run can lower them further with
    --set / the MCP / the API, but never raise them beyond the file.
    """
    req = req.model_copy()
    req.timeout_s = min(req.timeout_s, settings.max_timeout_s)
    if req.memory_mb is not None:
        req.memory_mb = min(req.memory_mb, settings.max_memory_mb)
    if len(req.input_files) > settings.max_input_files:
        raise InvalidRequestError(
            f"{len(req.input_files)} ficheiros de entrada — o limite são "
            f"{settings.max_input_files} (ver as definições)."
        )
    return req


def _validate_request(req: RunRequest) -> None:
    """Step 2 of the flow: validate program, profile and limits."""
    binary = req.binary
    if ".." in binary.parts:
        raise InvalidRequestError("O caminho do programa não pode conter '..'")
    # This check must happen before resolve: resolving first erases the very
    # symlink that the request policy refuses.
    if binary.is_symlink():
        raise InvalidRequestError("Ligações simbólicas não são permitidas.")
    try:
        binary = binary.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise InvalidRequestError(
            f"O programa '{req.binary}' não existe ou não é legível."
        ) from exc
    if binary.is_symlink():
        # Defensive against a filesystem race after the pre-resolve check.
        raise InvalidRequestError("Ligações simbólicas não são permitidas.")
    if binary.is_dir():
        # A bundle: the whole folder is staged and `entrypoint` says what
        # to run inside it.
        from .bundle import detect_entrypoint

        entry = detect_entrypoint(binary, req.entrypoint)
        req.binary = binary
        req.entrypoint = str(entry)
        # Do not return: bundles continue through the same input, limit and
        # root validation as a single-file program.
    else:
        if not binary.is_file():
            raise InvalidRequestError(f"'{req.binary}' não é um ficheiro.")
        req.binary = binary
        import sys

        if sys.platform.startswith("linux"):
            from ..backends.bwrap import detect_program_kind

            if detect_program_kind(binary) in ("pe", "batch"):
                raise InvalidRequestError(
                    "Este ficheiro é um programa Windows (PE/.exe ou batch). "
                    "O backend Linux não executa esse formato nativamente e "
                    "não usa Wine como fallback. Num host Windows escolha "
                    "o perfil 'windows-sandbox'; para Linux use um binário "
                    "ELF, script ou bundle Linux."
                )

    input_names: set[str] = set()
    if not binary.is_dir():
        input_names.add(binary.name.casefold())
    for f in req.input_files:
        p = Path(f)
        if p.is_symlink():
            raise InvalidRequestError(
                "Ligações simbólicas não são permitidas nos ficheiros de entrada."
            )
        try:
            p = p.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise InvalidRequestError(f"Ficheiro de entrada '{f}' não existe.") from exc
        if not p.is_file():
            raise InvalidRequestError(f"Ficheiro de entrada '{f}' não existe.")
        # Inputs are staged by basename into a flat directory. On Windows the
        # destination is case-insensitive, so reject case-folded collisions
        # everywhere rather than allowing backend-dependent overwrites.
        name = p.name.casefold()
        if name in input_names:
            raise InvalidRequestError(
                f"Nomes duplicados entre o programa e ficheiros de entrada: '{p.name}'."
            )
        input_names.add(name)

    if req.memory_mb is not None and req.memory_mb < 16:
        raise InvalidRequestError("Memória mínima é 16 MB.")
    if req.cpu_percent is not None and not (1 <= req.cpu_percent <= 400):
        raise InvalidRequestError("cpu_percent tem de estar entre 1 e 400.")

    if config.is_root():
        raise InvalidRequestError(
            "O SandboxLab recusa executar como root. Use um utilizador normal."
        )


def _validate_writable_paths(req: RunRequest) -> RunRequest:
    """§9/§16: writable host dirs must be real dirs, never / nor the home."""
    if not req.fs_writable_paths:
        return req
    resolved: list[Path] = []
    home = Path.home().resolve()
    for raw in req.fs_writable_paths:
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = Path.cwd() / p
        try:
            p = p.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise InvalidRequestError(
                f"Área gravável '{raw}' não existe: {exc}"
            ) from exc
        if not p.is_dir():
            raise InvalidRequestError(f"Área gravável '{raw}' tem de ser um diretório.")
        if p == Path("/") or p == home:
            raise InvalidRequestError(
                f"Área gravável '{raw}' é recusada: não pode ser '/' nem a "
                "pasta pessoal."
            )
        if p not in resolved:
            resolved.append(p)
    return req.model_copy(update={"fs_writable_paths": resolved})


def _apply_adaptive_limits(req: RunRequest, caps, profile) -> RunRequest:
    """Adaptive limits: percentages of the machine with caps (spec section 8)."""
    req = req.model_copy()
    if req.memory_mb is None:
        req.memory_mb = profile.memory_mb
    if req.memory_mb is None:
        # 25% of available RAM, with a hard cap of 75% total.
        adaptive = int(caps.ram_available_mb * 0.25)
        ceiling = int(caps.ram_total_mb * _MAX_MEMORY_FRACTION)
        req.memory_mb = max(64, min(adaptive, ceiling)) if ceiling else 512
    if profile.backend != "windows-sandbox":
        if req.cpu_percent is None:
            req.cpu_percent = profile.cpu_percent
        if req.cpu_percent is None:
            req.cpu_percent = min(50, _MAX_CPU_PERCENT)
        if req.max_processes is None:
            req.max_processes = profile.max_processes
    if req.network is None:
        req.network = profile.network
    return req


def _execute_backend(backend, req, caps, profile, report, settings):
    """Call the backend, passing the settings only if it accepts them.

    Backends written against the older signature keep working.
    """
    import inspect

    try:
        params = inspect.signature(backend.execute).parameters
    except (TypeError, ValueError):  # pragma: no cover - exotic callables
        params = {}
    if "settings" in params:
        return backend.execute(req, caps, profile, report, settings)
    return backend.execute(req, caps, profile, report)


def run(
    req: RunRequest,
    settings_overrides: dict | None = None,
    run_id: str | None = None,
) -> Report:
    """Run a program inside the sandbox and return the structured report.

    `settings_overrides` are the per-run limits (CLI --set, MCP, API).
    `run_id` lets the caller know the id BEFORE the run (the GUI tails
    the live log with it, the API can be cancelled by it).
    """
    from .settings import Settings, SettingsError

    try:
        settings = Settings.load().with_overrides(settings_overrides)
    except SettingsError as exc:
        raise InvalidRequestError(str(exc)) from exc

    run_id = run_id or uuid.uuid4().hex[:12]
    started = datetime.now(UTC).isoformat()

    # A run registered by the API/MCP can be cancelled from outside
    # (D41); the GUI brings its own event.
    from . import cancel as cancel_registry

    registered = cancel_registry.get(run_id)
    if registered is not None and req.cancel_event is None:
        req = req.model_copy(update={"cancel_event": registered})

    # Step 2: validation.
    _validate_request(req)

    profile_name = req.profile or settings.default_profile
    profile = get_profile(profile_name, allow_weak_isolation=req.allow_weak_isolation)
    # Every backend receives the effective profile. Settings already include
    # CLI/API/MCP overrides: they can tighten output, never exceed the
    # profile's own cap.
    profile = profile.model_copy(
        update={
            "max_output_bytes": min(profile.max_output_bytes, settings.max_output_bytes)
        }
    )

    # Adaptive defaults from profile + machine. A timeout explicitly
    # chosen by the user ALWAYS wins (the old "== 30" sentinel silently
    # ignored a deliberate 30 s — the wart from the handoff, C.1).
    if req.timeout_s is None:
        req = req.model_copy(update={"timeout_s": profile.timeout_s})
    req = _apply_settings(req, settings)

    # §9: writable areas come from the request or, by default, the profile.
    if not req.fs_writable_paths:
        req = req.model_copy(
            update={"fs_writable_paths": [Path(p) for p in profile.fs_writable_paths]}
        )
    req = _validate_writable_paths(req)

    # Steps 3-4: probe + backend selection (fail closed).
    caps = probe.get_capabilities()
    backend = select_backend(caps, profile, allow_weak=req.allow_weak_isolation)
    if req.warm_pool:
        if backend.name != "qemu-microvm":
            raise IsolationUnavailableError(
                "--warm-pool só está disponível no backend qemu-microvm (nível 0)."
            )
        from ..backends.qemu_vm import QemuVmBackend
        from ..vm.warm_pool import get_shared_pool

        image = backend._require_ready(caps)
        backend = QemuVmBackend(warm_pool=get_shared_pool(image, caps, profile))
    if backend.isolation_level > profile.min_isolation_level:
        raise IsolationUnavailableError(
            f"O perfil '{profile.name}' exige isolamento nível "
            f"{profile.min_isolation_level}, mas o melhor disponível é nível "
            f"{backend.isolation_level}. Recuso executar."
        )

    req = _apply_adaptive_limits(req, caps, profile)
    # Adaptive/profile defaults did not exist when the first settings clamp
    # ran. Clamp again so memory_mb=None cannot bypass max_memory_mb (in
    # particular the per-run settings_overrides supplied by MCP/API).
    req = _apply_settings(req, settings)

    report = Report(
        run_id=run_id,
        started_at=started,
        request=ReportRequest(
            binary=str(req.binary), args=list(req.args), profile=profile.name
        ),
        isolation=ReportIsolation(level=backend.isolation_level, backend=backend.name),
    )

    # Steps 5-13 are executed by the backend pipeline.
    try:
        report = _execute_backend(backend, req, caps, profile, report, settings)
    except IsolationUnavailableError:
        raise
    except InvalidRequestError:
        raise
    except InternalError:
        raise
    except Exception as exc:  # defensive: internal error must not crash clients
        raise InternalError(f"Erro interno durante a execução: {exc}") from exc

    # Backends that do not go through report.builder still get the static
    # block + explanation on the returned report (and re-persisted).
    if report.static is None or not report.explanation:
        from .static_analysis import enrich_report

        target = Path(req.binary)
        if target.is_dir() and req.entrypoint:
            entry = target / req.entrypoint
            if entry.is_file():
                target = entry
        enrich_report(report, target)
        try:
            from ..report.store import save_report

            save_report(report)
        except OSError:
            pass  # returned report still carries the enrichment

    return report
