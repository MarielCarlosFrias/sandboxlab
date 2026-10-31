"""Backend interface shared by all isolation backends (spec section 8)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from typing import Protocol

from ..core.models import Capabilities, Profile, Report, RunRequest


@dataclass
class RunContext:
    """Per-run working state passed to the backend (step 5 of the flow)."""

    run_id: str
    workdir: Path          # temp dir for this run, always deleted unless --keep
    sandbox_dir: Path      # where the program + inputs are staged
    writable_dir: Path     # the only writable area inside the sandbox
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
    network_attempts: list = field(default_factory=list)
    syscalls_blocked: list[str] = field(default_factory=list)
    monitors_unavailable: list[str] = field(default_factory=list)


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
            "Este backend ainda não executa programas em pasta (bundle). "
            "No Linux usa o bwrap (overlayfs, sem cópia) ou a microVM; "
            "no Windows usa a WSL2. O ponto de entrada seria: "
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
