"""Backend interface shared by all isolation backends (spec section 8)."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ..core.models import Capabilities, Profile, Report, RunRequest


@dataclass
class RunContext:
    """Per-run working state passed to the backend (step 5 of the flow)."""

    run_id: str
    workdir: Path  # temp dir for this run, always deleted unless --keep
    sandbox_dir: Path  # where the program + inputs are staged
    writable_dir: Path  # the only writable area inside the sandbox
    extra: dict = field(default_factory=dict)


@dataclass
class RawResult:
    """Raw data coming back from a backend execution (step 8)."""

    exit_code: int | None
    signal: int | None
    timed_out: bool
    stdout: bytes
    stderr: bytes
    wall_time_ms: int
    cpu_time_ms: int = 0
    peak_memory_mb: float = 0.0
    processes: int = 0
    killed_by_limit: str | None = None
    cancelled: bool = False  # the user asked to stop (GUI / API)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    network_attempts: list = field(default_factory=list)
    syscalls_blocked: list[str] = field(default_factory=list)
    monitors_unavailable: list[str] = field(default_factory=list)


def truncate_output(data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    """Cap one output stream and report whether bytes were actually lost."""
    limit = max(0, int(max_bytes))
    return data[:limit], len(data) > limit


@dataclass
class CapturedProcess:
    """Output and termination reason from :func:`communicate_bounded`."""

    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    cancelled: bool = False


def communicate_bounded(
    proc: subprocess.Popen,
    timeout_s: float,
    *,
    cancel_event: Any = None,
    on_stop: Callable[[str], None] | None = None,
    poll_s: float = 0.2,
    grace_s: float = 10.0,
) -> CapturedProcess:
    """Communicate with a deadline and cancellation, never waiting forever.

    ``on_stop`` receives ``"timeout"`` or ``"cancel"`` and must terminate
    only the resources belonging to this execution. Without it, only ``proc``
    is killed. Partial output from ``TimeoutExpired`` is retained as a last
    resort if even a killed process cannot be reaped promptly.
    """
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    partial_out = b""
    partial_err = b""
    reason: str | None = None

    def remember(exc: subprocess.TimeoutExpired) -> None:
        nonlocal partial_out, partial_err
        if exc.output is not None:
            partial_out = (
                exc.output.encode() if isinstance(exc.output, str) else exc.output
            )
        if exc.stderr is not None:
            partial_err = (
                exc.stderr.encode() if isinstance(exc.stderr, str) else exc.stderr
            )

    while reason is None:
        if cancel_event is not None and cancel_event.is_set():
            reason = "cancel"
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            reason = "timeout"
            break
        try:
            out, err = proc.communicate(timeout=min(poll_s, remaining))
            return CapturedProcess(out or b"", err or b"")
        except subprocess.TimeoutExpired as exc:
            remember(exc)

    if on_stop is not None:
        on_stop(reason)
    else:
        try:
            proc.kill()
        except OSError:
            pass

    for attempt in range(2):
        try:
            out, err = proc.communicate(timeout=grace_s)
            return CapturedProcess(
                out or b"",
                err or b"",
                timed_out=reason == "timeout",
                cancelled=reason == "cancel",
            )
        except subprocess.TimeoutExpired as exc:
            remember(exc)
            if attempt == 0:
                try:
                    proc.kill()
                except OSError:
                    pass
    return CapturedProcess(
        partial_out,
        partial_err,
        timed_out=reason == "timeout",
        cancelled=reason == "cancel",
    )


def timeout_of(req, profile) -> int:
    """The effective timeout in seconds (the profile decides if None)."""
    value = getattr(req, "timeout_s", None)
    if value is None:
        value = getattr(profile, "timeout_s", 30) or 30
    return int(value)


def reject_bundle(req) -> None:
    """Clear refusal for the backends that cannot run a folder yet.

    Fail closed with an honest message instead of an obscure IO error.
    """
    from pathlib import Path as _Path

    from ..core.errors import InvalidRequestError

    if _Path(req.binary).is_dir():
        raise InvalidRequestError(
            "Este backend não executa programas em pasta (bundle). "
            "Usa o backend bwrap num host Linux com esse suporte. "
            "O ponto de entrada seria: "
            f"--entrypoint {req.entrypoint or '<ficheiro>'}"
        )


class Backend(Protocol):
    name: str
    isolation_level: int

    def is_available(self, caps: Capabilities) -> bool: ...
    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        """Steps 5-13 of the flow: prepare, run, monitor, report, clean.

        `settings` carries the effective limits (see core/settings.py);
        backends that ignore it simply use the default.
        """
        ...
