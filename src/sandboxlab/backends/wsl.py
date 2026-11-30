"""WSL2 + bwrap backend — the main Windows backend, level 1 (spec §8.2).

Runs the EXACT same §8.3 bwrap command inside a dedicated WSL distro:
    wsl.exe -d sandboxlab --exec bwrap ...

Security rules (§8.2 WSL2):
- the distro MUST have Windows access disabled (/etc/wsl.conf: automount off,
  interop off, appendWindowsPath off) — `sandboxlab wsl setup` enforces it
- files enter the distro's OWN filesystem by controlled copy (never a
  Windows mount inside the sandbox); results come back the same way
- fds don't cross the wsl.exe boundary → no --json-status-fd; bwrap setup
  failures are detected from stderr and raise InternalError (exit 4)
"""

from __future__ import annotations

import base64
import shutil
import subprocess
import time
from pathlib import PurePosixPath
from typing import Any

from ..core.errors import InternalError, InvalidRequestError
from ..core.models import (
    Capabilities,
    NetworkMode,
    Profile,
    Report,
    RunRequest,
)
from .base import (
    RawResult,
    RunContext,
    communicate_bounded,
    timeout_of,
    truncate_output,
)
from .bwrap import build_bwrap_command, detect_program_kind, program_argv

DISTRO = "sandboxlab"
_REMOTE_BASE = "/tmp/sandboxlab"


def wsl_conf_text() -> str:
    """Locked-down /etc/wsl.conf (pure, testable).

    Without this, a malicious program would see C:\\ and could launch
    .exe files on the host (spec §8.2.2).
    """
    return (
        "[automount]\n"
        "enabled = false\n\n"
        "[interop]\n"
        "enabled = false\n"
        "appendWindowsPath = false\n"
    )


def build_wsl_command(argv: list[str], distro: str = DISTRO) -> list[str]:
    """Pure: wrap the in-distro argv with wsl.exe --exec (no shell)."""
    return ["wsl.exe", "-d", distro, "--exec", *argv]


def _wsl(
    distro_argv: list[str], timeout_s: int = 30, stdin_data: bytes | None = None
) -> subprocess.CompletedProcess:
    return subprocess.run(
        build_wsl_command(distro_argv),
        input=stdin_data,
        capture_output=True,
        timeout=timeout_s,
        check=False,
    )


def build_bundle_tar(root) -> bytes:
    """Pure: tar of a bundle as bytes (regular files only, no symlinks)."""
    import io
    import tarfile
    from pathlib import Path

    root = Path(root)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                continue
            if path.is_file():
                tar.add(
                    path, arcname=path.relative_to(root).as_posix(), recursive=False
                )
    return buf.getvalue()


def bundle_has_symlinks(root) -> bool:
    from pathlib import Path

    return any(p.is_symlink() for p in Path(root).rglob("*"))


def remote_available(caps: Capabilities, tool: str) -> bool:
    """True when the dedicated distro exists AND has `tool` installed."""
    if shutil.which("wsl.exe") is None or not caps.wsl2:
        return False
    try:
        proc = subprocess.run(
            build_wsl_command(["which", tool]),
            capture_output=True,
            timeout=15,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _validate_options(req: RunRequest, profile: Profile) -> None:
    network = req.network or profile.network
    if network in (NetworkMode.LOOPBACK, NetworkMode.PROXY_LOG):
        raise InvalidRequestError(
            f"O modo de rede '{network.value}' não está implementado no "
            "backend WSL2+bwrap; sem proxy/log ou loopback configurado, "
            "recuso executar. Usa 'none' ou 'allow'."
        )
    monitor = bool(req.monitor_syscalls or profile.monitor_syscalls)
    if req.light and monitor:
        raise InvalidRequestError(
            "light=true é incompatível com monitor_syscalls no backend WSL2."
        )
    unsupported = []
    if req.fs_writable_paths:
        unsupported.append("fs_writable_paths (pastas do host Windows)")
    if req.share_display:
        unsupported.append("share_display")
    if req.share_audio:
        unsupported.append("share_audio")
    if unsupported:
        raise InvalidRequestError(
            "Opções não suportadas pelo backend WSL2+bwrap: " + ", ".join(unsupported)
        )


class WslBackend:
    name = "wsl2-bwrap"
    isolation_level = 1

    def is_available(self, caps: Capabilities) -> bool:
        if shutil.which("wsl.exe") is None or not caps.wsl2:
            return False
        try:
            return _wsl(["true"], timeout_s=15).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        # §8.3.3 program classification (host side; same bytes).
        _validate_options(req, profile)
        from ..core.bundle import check_bundle_size, detect_entrypoint, is_bundle

        bundle_entry: str | None = None
        bundle_kind = ""
        if is_bundle(req.binary):
            # WSL2 copies the folder into the distro's own filesystem; the
            # Windows mount is never exposed inside the sandbox (§8.2).
            max_bytes = getattr(settings, "max_bundle_bytes", 512 * 1024 * 1024)
            max_files = getattr(settings, "max_bundle_files", 20_000)
            check_bundle_size(req.binary, max_bytes=max_bytes, max_files=max_files)
            if bundle_has_symlinks(req.binary):
                raise InvalidRequestError(
                    "O bundle contém ligações simbólicas; o backend WSL2 "
                    "recusa copiá-las para a distro. Usa o backend bwrap no "
                    "Linux (que valida os destinos) ou remove as ligações."
                )
            entry_rel = detect_entrypoint(req.binary, req.entrypoint)
            bundle_entry = entry_rel.as_posix()
            bundle_kind = detect_program_kind(req.binary / entry_rel)
            if bundle_kind in ("pe", "batch"):
                raise InvalidRequestError(
                    "O ponto de entrada do bundle é um programa Windows "
                    f"({bundle_kind}); o WSL2 corre Linux. Usa o perfil "
                    "'windows-sandbox' num host Windows para .exe."
                )
            kind = bundle_kind
        else:
            kind = detect_program_kind(req.binary)
        if kind in ("pe", "batch"):
            # The dedicated distro has interop DISABLED (§8.2.2) — Windows
            # programs cannot be launched from inside it. This is by design.
            raise InvalidRequestError(
                "A distro WSL dedicada tem o interop com o Windows "
                "DESLIGADO (§8.2.2), por isso .exe/.bat não podem ser "
                "lançados a partir dela. Usa o backend Windows Sandbox ou "
                "Job Objects para programas Windows."
            )

        remote = f"{_REMOTE_BASE}-{report.run_id}"
        ctx = RunContext(
            run_id=report.run_id,
            workdir=PurePosixPath(remote),  # distro-side paths
            sandbox_dir=PurePosixPath(f"{remote}/input"),
            writable_dir=PurePosixPath(f"{remote}/work"),
        )
        if bundle_entry:
            ctx.extra["program_argv"] = program_argv(
                bundle_kind, req, entry=f"/sandbox/bundle/{bundle_entry}"
            )
            ctx.extra["chdir"] = "/sandbox/bundle"
            ctx.extra["bundle_entry"] = bundle_entry
        else:
            ctx.extra["program_argv"] = program_argv(kind, req)

        try:
            self._setup_dirs(ctx)
            self._push(req, ctx)
            ctx.extra["fs_snapshot_before"] = self._snapshot(ctx)

            raw = self._run_isolated(req, ctx, profile, caps, settings)
            after = self._remote_files(ctx)
            from ..monitor.fs_diff import diff_snapshots

            ctx.extra["fs_diff_override"] = diff_snapshots(
                ctx.extra["fs_snapshot_before"], after
            )

            from ..report.builder import finish_report

            report.duration_ms = raw.wall_time_ms
            return finish_report(report, raw, req, profile, ctx)
        finally:
            if not req.keep:
                self._cleanup(ctx)

    # -- preparation -------------------------------------------------------

    def _setup_dirs(self, ctx: RunContext) -> None:
        proc = _wsl(
            [
                "sh",
                "-c",
                f"mkdir -p '{ctx.sandbox_dir}' '{ctx.writable_dir}' && chmod 700 '{ctx.writable_dir}'",
            ]
        )
        if proc.returncode != 0:
            raise InternalError(
                "Não consegui preparar as pastas na distro WSL: "
                + proc.stderr.decode("utf-8", errors="replace")[:200]
            )

    def _push(self, req: RunRequest, ctx: RunContext) -> None:
        """Copy program + inputs INTO the distro (controlled copy, §8.2)."""
        if ctx.extra.get("bundle_entry"):
            self._push_bundle(req, ctx)
            return
        files = [req.binary, *req.input_files]
        for f in files:
            data = f.read_bytes()
            b64 = base64.b64encode(data)
            dest = ctx.sandbox_dir / f.name
            proc = _wsl(
                ["sh", "-c", f"base64 -d > '{dest}'"],
                stdin_data=b64,
                timeout_s=60,
            )
            if proc.returncode != 0:
                raise InternalError(
                    f"Falha a copiar '{f.name}' para a distro: "
                    + proc.stderr.decode("utf-8", errors="replace")[:200]
                )
        # exec bit for the program (ELF); harmless for scripts
        _wsl(["chmod", "755", str(ctx.sandbox_dir / req.binary.name)])

    def _push_bundle(self, req: RunRequest, ctx: RunContext) -> None:
        """Send the bundle as a tar stream into the distro (no Windows mount)."""
        dest = ctx.sandbox_dir / "bundle"
        proc = _wsl(
            ["sh", "-c", f"mkdir -p '{dest}' && tar -xf - -C '{dest}'"],
            stdin_data=build_bundle_tar(req.binary),
            timeout_s=300,
        )
        if proc.returncode != 0:
            raise InternalError(
                "Falha a copiar o bundle para a distro WSL: "
                + proc.stderr.decode("utf-8", errors="replace")[:200]
            )
        entry = ctx.extra["bundle_entry"]
        _wsl(["chmod", "755", f"{dest}/{entry}"])
        for src in req.input_files:
            data = src.read_bytes()
            proc = _wsl(
                ["sh", "-c", f"base64 -d > '{ctx.sandbox_dir / src.name}'"],
                stdin_data=base64.b64encode(data),
                timeout_s=60,
            )
            if proc.returncode != 0:
                raise InternalError(
                    f"Falha a copiar '{src.name}' para a distro: "
                    + proc.stderr.decode("utf-8", errors="replace")[:200]
                )

    # -- execution ---------------------------------------------------------

    def _run_isolated(
        self,
        req: RunRequest,
        ctx: RunContext,
        profile: Profile,
        caps: Capabilities,
        settings: Any = None,
    ) -> RawResult:
        _validate_options(req, profile)
        max_out = profile.max_output_bytes
        if settings is not None:
            max_out = min(max_out, getattr(settings, "max_output_bytes", max_out))
        # Inner layers WITHOUT status fd: bwrap (§8.3.1 mounts + clearenv)
        # → prlimit. systemd-run inside the distro is not assumed (MVP).
        inner = build_bwrap_command(req, ctx, profile, status_fd=None)
        notes = [
            (
                "WSL2: sem --json-status-fd através do wsl.exe (fds não "
                "atravessam a fronteira); falhas de preparação detectadas pelo "
                "stderr."
            ),
            "systemd-run não é usado na distro (MVP): limites por rlimits.",
        ]

        network = req.network or profile.network
        monitor_syscalls = bool(req.monitor_syscalls or profile.monitor_syscalls)
        if (network == NetworkMode.NONE or monitor_syscalls) and not req.light:
            if remote_available(caps, "strace"):
                from ..monitor.network import STRACE_LOG_NAME
                from ..monitor.syscalls import syscall_trace_set

                trace_set = syscall_trace_set(
                    monitor_syscalls, bool(req.monitor_syscalls)
                )
                inner = [
                    "strace",
                    "-f",
                    "-qq",
                    "-e",
                    f"trace={trace_set}",
                    "-o",
                    f"{ctx.workdir}/{STRACE_LOG_NAME}",
                    "--",
                ] + inner
            else:
                notes.append(
                    "strace indisponível na distro: tentativas de rede não "
                    "foram registadas (a rede continuou desligada)."
                )
        elif req.light and network == NetworkMode.NONE:
            notes.append(
                "modo leve: monitorização de rede desativada "
                "(a rede continuou desligada)."
            )

        argv = build_wsl_command(inner)
        t0 = time.monotonic()
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
        )

        def stop_execution(_reason: str) -> None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                subprocess.run(
                    ["wsl.exe", "--terminate", DISTRO],
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass

        captured = communicate_bounded(
            proc,
            timeout_of(req, profile),
            cancel_event=req.cancel_event,
            on_stop=stop_execution,
        )
        out, err = captured.stdout, captured.stderr
        timed_out = captured.timed_out
        wall_ms = int((time.monotonic() - t0) * 1000)

        text_err = err.decode("utf-8", errors="replace")
        if (
            not timed_out
            and proc.returncode not in (0, None)
            and ("bwrap:" in text_err)
        ):
            # bwrap died before starting the program (no status fd here).
            raise InternalError(
                "O bwrap (na distro WSL) não conseguiu preparar o sandbox "
                f"(o programa não chegou a executar): {text_err.strip()}. "
                f"argv: {argv}"
            )

        attempts = []
        syscalls: list[str] = []
        remote_log = f"{ctx.workdir}/.sandboxlab_strace.log"
        try:
            read = _wsl(["cat", remote_log], timeout_s=20)
            if read.returncode == 0:
                text = read.stdout.decode("utf-8", errors="replace")
                from ..monitor.network import parse_attempts

                attempts = parse_attempts(text)
                if monitor_syscalls:
                    from ..monitor.syscalls import parse_failed_syscalls

                    syscalls = parse_failed_syscalls(text)
        except (OSError, subprocess.TimeoutExpired):
            pass

        out, stdout_truncated = truncate_output(out, max_out)
        err, stderr_truncated = truncate_output(err, max_out)
        return RawResult(
            exit_code=proc.returncode
            if proc.returncode is not None and proc.returncode >= 0
            else None,
            signal=None,
            timed_out=timed_out,
            cancelled=captured.cancelled,
            stdout=out,
            stderr=err,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            wall_time_ms=wall_ms,
            killed_by_limit=None,
            network_attempts=attempts,
            syscalls_blocked=syscalls,
            monitors_unavailable=[
                *notes,
                (
                    "recursos (pico de memória/CPU) não monitorizados através "
                    "do wsl.exe no MVP"
                ),
                (
                    "timeout/cancelamento termina a distro WSL dedicada; "
                    "execuções WSL concorrentes na mesma distro são interrompidas"
                ),
            ],
        )

    # -- results -----------------------------------------------------------

    def _snapshot(self, ctx: RunContext) -> dict[str, tuple[int, str]]:
        return self._remote_files(ctx)

    def _remote_files(self, ctx: RunContext) -> dict[str, tuple[int, str]]:
        """(path -> (size, sha256)) of files in the writable area.

        Filenames containing newlines break this listing (documented in
        docs/DECISIONS.md); spaces are handled by -print0/xargs -0.
        """
        script = (
            f"cd '{ctx.writable_dir}' && find . -type f -print0 | "
            "xargs -0 sha256sum | while IFS= read -r line; do "
            "h=${line%% *}; p=${line#*  }; "
            's=$(stat -c %s "$p"); printf "%s\\t%s\\t%s\\n" "$h" "$s" "${p#./}"; done'
        )
        try:
            proc = _wsl(["sh", "-c", script], timeout_s=30)
        except (OSError, subprocess.TimeoutExpired):
            return {}
        files: dict[str, tuple[int, str]] = {}
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and len(parts[0]) == 64:
                digest, size, path = parts
                files[path] = (int(size) if size.isdigit() else 0, digest)
        return files

    def _cleanup(self, ctx: RunContext) -> None:
        try:
            _wsl(["rm", "-rf", str(ctx.workdir)], timeout_s=20)
        except (OSError, subprocess.TimeoutExpired):
            pass  # /tmp is wiped with the distro anyway
