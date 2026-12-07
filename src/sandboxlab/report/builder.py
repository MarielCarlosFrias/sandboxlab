"""Report assembly: monitor data + sanitize + risk heuristic + persist
(spec sections 6 steps 10-13, 11)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ..backends.base import RawResult, RunContext
from ..core.models import (
    NetworkMode,
    Profile,
    Report,
    ReportOutput,
    ReportReplay,
    ReportResult,
    ResourceReport,
    RiskLevel,
    RiskReport,
    RunRequest,
    SyscallTraceRecord,
)
from ..monitor.fs_diff import diff_snapshots, snapshot_dir
from .sanitize import sanitize_text
from .store import save_report

_MEMORY_ERRORS = (
    "std::bad_alloc",
    "bad_alloc",
    "MemoryError",
    "Cannot allocate memory",
    "OutOfMemoryError",
    "MemoryError:",
)


def _looks_like_memory_exhaustion(report: Report) -> bool:
    """Did the program die because it ran out of memory?

    A C++ `std::bad_alloc` or a Python `MemoryError` in the output is
    the program's own way of saying "I could not allocate" — the report
    must point at the limit, not hide it.
    """
    text = f"{report.output.stderr}\n{report.output.stdout}"
    return any(marker in text for marker in _MEMORY_ERRORS)


def _sha256_file(path: Path) -> str:
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _replay_block(req, profile, ctx) -> ReportReplay:
    """The 'how to repeat this run' block (D42)."""
    import shlex

    binary = Path(req.binary)
    digest = ""
    if binary.is_file():
        digest = _sha256_file(binary)
    elif binary.is_dir() and req.entrypoint:
        candidate = binary / req.entrypoint
        if candidate.is_file():
            digest = _sha256_file(candidate)

    parts = ["sandboxlab", "run", str(binary), *req.args]
    parts += ["--profile", profile.name]
    if req.timeout_s is not None:
        parts += ["--timeout", str(req.timeout_s)]
    if req.memory_mb:
        parts += ["--memory", str(req.memory_mb)]
    if req.entrypoint:
        parts += ["--entrypoint", req.entrypoint]
    for f in req.input_files:
        parts += ["--input", str(f)]
    if getattr(req, "monitor_syscalls", False):
        parts.append("--monitor")
    if getattr(req, "share_display", False):
        parts.append("--share-display")
    if getattr(req, "share_audio", False):
        parts.append("--share-audio")
    return ReportReplay(
        command=list(ctx.extra.get("command", [])),
        argv=list(ctx.extra.get("program_argv", [])),
        binary_sha256=digest,
        profile=profile.model_dump(),
        replay=" ".join(shlex.quote(p) for p in parts),
    )


def _assess_risk(report: Report, profile: Profile) -> RiskReport:
    """Heuristic risk level. NEVER a 'safe' verdict (spec section 2.3)."""
    reasons: list[str] = []
    level = RiskLevel.LOW

    def bump(new: RiskLevel, reason: str) -> None:
        nonlocal level
        reasons.append(reason)
        order = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]
        if order.index(new) > order.index(level):
            level = new

    if _looks_like_memory_exhaustion(report):
        bump(
            RiskLevel.MEDIUM,
            "o programa esgotou a memória (bad_alloc/MemoryError) — talvez o "
            "limite de memória seja pequeno para ele",
        )
    if any("ENFRAQUECIDO" in note for note in report.isolation.notes):
        bump(
            RiskLevel.MEDIUM,
            "o isolamento foi enfraquecido (sessão gráfica partilhada com o programa)",
        )
    if report.result.timed_out:
        bump(RiskLevel.MEDIUM, "o programa não terminou dentro do tempo limite")
    if report.result.killed_by_limit:
        bump(
            RiskLevel.HIGH,
            f"o programa foi morto por exceder um limite "
            f"({report.result.killed_by_limit})",
        )
    if report.network.mode == NetworkMode.NONE and report.network.attempts:
        total = sum(a.count for a in report.network.attempts)
        bump(
            RiskLevel.HIGH,
            f"tentou {total} ligação(ões) de rede com a rede desligada",
        )
    if profile.max_processes and report.resources.processes >= max(
        1, int(profile.max_processes * 0.9)
    ):
        bump(
            RiskLevel.HIGH,
            "atingiu o limite de processos (possível fork bomb)",
        )
    n_files = len(report.files.created)
    if n_files > 500:
        bump(RiskLevel.MEDIUM, f"criou {n_files} ficheiros na área temporária")
    if report.syscalls_blocked:
        bump(
            RiskLevel.MEDIUM,
            f"{len(report.syscalls_blocked)} tipo(s) de syscall a falhar "
            "(EPERM/EACCES/ENOSYS) — observado pelo strace, não bloqueado",
        )
    if not reasons:
        reasons.append(
            "sem sinais de comportamento hostil na superfície "
            "observada — isto não significa que seja seguro"
        )
    return RiskReport(level=level, reasons=reasons)


def finish_report(
    report: Report,
    raw: RawResult,
    req: RunRequest,
    profile: Profile,
    ctx: RunContext,
) -> Report:
    """Steps 10-13: collect monitors, sanitize, assess risk, persist."""

    # Result.
    report.result = ReportResult(
        exit_code=raw.exit_code,
        signal=raw.signal,
        timed_out=raw.timed_out,
        killed_by_limit=raw.killed_by_limit,
    )
    # SandboxLab's own timer/resource enforcement has its own exit code.
    # The program's exit_code (including 5 or 124) remains independent.
    if raw.timed_out or raw.killed_by_limit:
        report.sandboxlab_exit_code = 5

    if raw.cancelled:
        # No schema change: the cancellation is stated in the warnings.
        report.warnings.append(
            "Execução cancelada pelo utilizador (o programa foi terminado)."
        )

    # Output: untrusted, sanitized, capped.
    stdout, trunc_out = sanitize_text(raw.stdout)
    stderr, trunc_err = sanitize_text(raw.stderr)
    # Backends can truncate at the byte limit before sanitize_text sees the
    # data. Preserve that fact instead of letting sanitization reset it.
    trunc_out = trunc_out or bool(getattr(raw, "stdout_truncated", False))
    trunc_err = trunc_err or bool(getattr(raw, "stderr_truncated", False))
    report.output = ReportOutput(
        untrusted=True,
        stdout=stdout,
        stderr=stderr,
        truncated=trunc_out or trunc_err,
    )

    # Filesystem diff (step 10). The strace log lives on the HOST workdir,
    # outside the writable area, so nothing of ours leaks into the diff.
    # Backends that compute the diff themselves (WSL) pass an override.
    before = ctx.extra.get("fs_snapshot_before", {})
    override = ctx.extra.get("fs_diff_override")
    if override is not None:
        report.files = override
    else:
        after = snapshot_dir(ctx.writable_dir)
        report.files = diff_snapshots(before, after)

    # D42: everything needed to repeat this run.
    report.replay = _replay_block(req, profile, ctx)

    # Network attempts parsed earlier by the backend (strace log).
    if raw.network_attempts:
        report.network.attempts = raw.network_attempts
    report.network.mode = req.network or profile.network

    # Resources.
    report.resources = ResourceReport(
        peak_memory_mb=round(raw.peak_memory_mb, 1),
        cpu_time_ms=raw.cpu_time_ms,
        wall_time_ms=raw.wall_time_ms,
        processes=raw.processes,
    )

    report.syscalls_blocked = list(raw.syscalls_blocked)
    report.syscalls_trace = [
        SyscallTraceRecord.model_validate(item)
        for item in ctx.extra.get("syscalls_trace", [])
    ]
    report.syscalls_trace_truncated = bool(
        ctx.extra.get("syscalls_trace_truncated", False)
    )
    report.monitors_unavailable = list(raw.monitors_unavailable)

    if (req.network or profile.network) in (NetworkMode.ALLOW, NetworkMode.PROXY_LOG):
        report.warnings.append(
            "A rede esteve ativa nesta execução (perfil permite). "
            "O risco é inerentemente maior."
        )

    report.risk = _assess_risk(report, profile)

    # --detail brief: keep counts and alerts, drop bulky lists/output.
    if req.detail == "brief":
        report.output = ReportOutput(
            untrusted=True,
            stdout="",
            stderr="",
            truncated=report.output.truncated
            or bool(report.output.stdout or report.output.stderr),
        )
        report.files.truncated = (
            report.files.truncated
            or len(report.files.created) > 25
            or len(report.files.modified) > 25
            or len(report.files.deleted) > 25
        )
        report.files.created = report.files.created[:25]
        report.files.modified = report.files.modified[:25]
        report.files.deleted = report.files.deleted[:25]
    elif req.detail == "full":
        # full adds no presentation-level trimming, but collection limits
        # may already have cut output or monitor lists. Never claim otherwise.
        truncated_parts = []
        if report.output.truncated:
            truncated_parts.append("output")
        if report.files.truncated:
            truncated_parts.append("files")
        if report.files_accessed_truncated:
            truncated_parts.append("files_accessed")
        if report.syscalls_trace_truncated:
            truncated_parts.append("syscalls_trace")
        if truncated_parts:
            report.warnings.append(
                "detail=full: sem cortes adicionais de apresentação; "
                "os limites de recolha já truncaram: "
                + ", ".join(truncated_parts)
                + "."
            )
        else:
            report.warnings.append(
                "detail=full: sem cortes adicionais de apresentação; "
                "aplicam-se os limites de recolha documentados."
            )
        if (
            not report.syscalls_trace
            and not req.light
            and not any("strace" in note for note in report.monitors_unavailable)
        ):
            report.monitors_unavailable.append(
                "syscalls não observadas: detail=full não produziu "
                "syscalls_trace neste backend"
            )

    # Static evidence + plain-language summary (never fails the run).
    from ..core.static_analysis import enrich_report

    target = Path(req.binary)
    if target.is_dir() and req.entrypoint:
        entry = target / req.entrypoint
        if entry.is_file():
            target = entry
    enrich_report(report, target)

    save_report(report)
    return report
