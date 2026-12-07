"""Core pydantic models: RunRequest, Report, Capabilities, Profile.

The Report model is the stable contract described in spec section 11.
Fields must never be removed or renamed within a major schema version.
"""

from __future__ import annotations

import sys
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1.0"

# Hard caps applied everywhere (spec sections 10, 11, 13, 16)
MAX_OUTPUT_BYTES = 1_000_000  # 1 MB per stream
MAX_FILES_IN_DIFF = 10_000
MAX_TIMEOUT_S = 3600
MIN_TIMEOUT_S = 1
MIN_MEMORY_MB = 16


class NetworkMode(str, Enum):
    NONE = "none"
    LOOPBACK = "loopback"
    PROXY_LOG = "proxy-log"
    ALLOW = "allow"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RunRequest(BaseModel):
    """A request to run a program inside the sandbox (spec section 6)."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    binary: Path
    args: list[str] = Field(default_factory=list)
    # None means omitted: the effective Settings.default_profile decides.
    # An explicit "strict" must not be confused with that omission.
    profile: str | None = None
    timeout_s: int | None = None  # None = the profile decides (§9)
    memory_mb: int | None = None  # None = adaptive (percentage of machine)
    cpu_percent: int | None = None  # None = adaptive
    max_processes: int | None = None
    network: NetworkMode | None = None  # None = profile decides
    input_files: list[Path] = Field(default_factory=list)
    keep: bool = False  # keep the temp workdir after the run
    detail: Literal["brief", "normal", "full"] = "normal"
    fields: list[str] | None = None  # agent asks only for what it needs
    allow_weak_isolation: bool = False
    interpreter: str | None = None  # force interpreter (spec §8.3.3)
    light: bool = False  # light mode: skip heavy monitors (network strace)
    warm_pool: bool = False  # opt-in: reuse pre-booted QEMU within this process
    fs_writable_paths: list[Path] = Field(default_factory=list)  # §9 build
    entrypoint: str | None = None  # file to run inside a bundle (folder)
    monitor_syscalls: bool = False  # observe syscalls + data files (§10)
    share_display: bool = False  # give the program the X11/Wayland display
    share_audio: bool = False  # give the program the sound devices
    cancel_event: Any | None = Field(
        default=None, exclude=True, repr=False
    )  # threading.Event: the UI asks the core to stop

    @field_validator("binary", "input_files", mode="before")
    @classmethod
    def _to_path(cls, v):
        if isinstance(v, str):
            return Path(v)
        if isinstance(v, list):
            return [Path(x) if isinstance(x, str) else x for x in v]
        return v

    @field_validator("profile")
    @classmethod
    def _profile_name(cls, v):
        if v is None:
            return None
        if not v.strip():
            raise ValueError("profile não pode ser vazio; use None para a omissão")
        return v.strip()

    @field_validator("timeout_s")
    @classmethod
    def _timeout_range(cls, v):
        if v is None:
            return v
        if not (MIN_TIMEOUT_S <= v <= MAX_TIMEOUT_S):
            raise ValueError(
                f"timeout_s fora do intervalo permitido ({MIN_TIMEOUT_S}-{MAX_TIMEOUT_S})"
            )
        return v


class Capabilities(BaseModel):
    """Result of the capability probe (spec section 7). Cached on disk."""

    platform: str = Field(default_factory=lambda: sys.platform)
    # Linux
    user_namespaces: bool = False
    cgroups_v2: bool = False
    overlayfs: bool = False
    bwrap: bool = False
    bwrap_works: bool = False  # real execution test, not just presence
    overlay_works: bool = False  # bwrap can mount an overlayfs (bundles)
    overlay_works_unprivileged: bool = False  # ... with a non-setuid bwrap
    systemd_run_user: bool = False
    seccomp: bool = False
    podman: bool = False
    docker: bool = False
    kvm: bool = False
    # Windows
    windows_edition: str | None = None
    wsl2: bool = False
    windows_sandbox: bool = False
    whpx: bool = False
    is_admin: bool = False
    # Hardware
    ram_total_mb: int = 0
    ram_available_mb: int = 0
    cpu_count: int = 1
    vm_accel: Literal["kvm", "whpx", "none"] = "none"
    # VM image installed?
    vm_installed: bool = False

    def isolation_level(self) -> int | None:
        """Best isolation level achievable on this machine (None = none)."""
        if self.platform.startswith("linux"):
            if self.vm_installed and self.kvm:
                return 0
            if self.bwrap_works and self.cgroups_v2 and self.seccomp:
                return 1
            if self.bwrap_works:
                return 2
            if self.podman or self.docker:
                return 3
            return 4
        if self.platform.startswith("win"):
            if self.vm_installed and self.whpx:
                return 0
            if self.wsl2:
                return 1
            if self.windows_sandbox:
                return 2
            if self.podman:
                return 3
            return 4
        return None


class Profile(BaseModel):
    """A sandbox profile (spec section 9)."""

    name: str
    description: str = ""
    # Optional explicit backend restriction. It only narrows selection; it
    # never bypasses the profile's minimum isolation or weak-backend consent.
    backend: str | None = None
    min_isolation_level: int = 1
    network: NetworkMode = NetworkMode.NONE
    timeout_s: int = 30
    memory_mb: int | None = None
    cpu_percent: int | None = None
    max_processes: int = 128
    max_output_bytes: int = MAX_OUTPUT_BYTES
    fs_writable_paths: list[str] = Field(default_factory=list)
    monitor_syscalls: bool = False
    builtin: bool = False

    @field_validator("min_isolation_level")
    @classmethod
    def _level_range(cls, v: int) -> int:
        if not (0 <= v <= 4):
            raise ValueError("min_isolation_level tem de estar entre 0 e 4")
        return v


# ---- Report sub-models (spec section 11) ----


class ReportRequest(BaseModel):
    binary: str
    args: list[str] = Field(default_factory=list)
    profile: str


class ReportIsolation(BaseModel):
    level: int
    backend: str
    notes: list[str] = Field(default_factory=list)


class ReportResult(BaseModel):
    exit_code: int | None = None
    signal: int | None = None
    timed_out: bool = False
    killed_by_limit: str | None = None


class ReportOutput(BaseModel):
    untrusted: bool = True
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False


class FileEntry(BaseModel):
    path: str
    size_bytes: int = 0
    sha256: str = ""


class FileDiff(BaseModel):
    created: list[FileEntry] = Field(default_factory=list)
    modified: list[FileEntry] = Field(default_factory=list)
    deleted: list[str] = Field(default_factory=list)
    truncated: bool = False


class NetworkAttempt(BaseModel):
    destination: str
    port: int | None = None
    protocol: str = "tcp"
    count: int = 1
    bytes_sent: int = 0
    bytes_received: int = 0


class NetworkReport(BaseModel):
    mode: NetworkMode = NetworkMode.NONE
    attempts: list[NetworkAttempt] = Field(default_factory=list)
    unavailable_reason: str | None = None


class ResourceReport(BaseModel):
    peak_memory_mb: float = 0.0
    cpu_time_ms: int = 0
    wall_time_ms: int = 0
    processes: int = 0


class RiskReport(BaseModel):
    level: RiskLevel = RiskLevel.LOW
    reasons: list[str] = Field(default_factory=list)


class ReportReplay(BaseModel):
    """Everything needed to repeat a run (D42)."""

    command: list[str] = Field(default_factory=list)  # the host command
    argv: list[str] = Field(default_factory=list)  # the in-sandbox argv
    binary_sha256: str = ""
    profile: dict = Field(default_factory=dict)  # the profile that ran
    replay: str = ""  # a copy-paste command


class SyscallTraceRecord(BaseModel):
    """One name/errno group from a full strace capture.

    ``count`` covers every observed call in the group. The remaining fields
    describe the first observed example; later calls can have different
    arguments, results, or pids.
    """

    name: str
    args: str = ""
    result: int | str | None = None
    errno: str | None = None
    pid: int | None = None
    count: int = Field(default=1, ge=1)


class Report(BaseModel):
    """Full run report. Stable contract, schema 1.0."""

    schema_version: str = SCHEMA_VERSION
    run_id: str
    started_at: str
    duration_ms: int = 0
    request: ReportRequest
    isolation: ReportIsolation
    result: ReportResult = Field(default_factory=ReportResult)
    output: ReportOutput = Field(default_factory=ReportOutput)
    files: FileDiff = Field(default_factory=FileDiff)
    network: NetworkReport = Field(default_factory=NetworkReport)
    resources: ResourceReport = Field(default_factory=ResourceReport)
    syscalls_blocked: list[str] = Field(default_factory=list)
    syscalls_executed: list[str] = Field(default_factory=list)  # §10
    syscalls_trace: list[SyscallTraceRecord] = Field(default_factory=list)
    syscalls_trace_truncated: bool = False
    files_accessed: list[str] = Field(default_factory=list)  # §10 (observado)
    files_accessed_truncated: bool = False
    monitors_unavailable: list[str] = Field(default_factory=list)
    risk: RiskReport = Field(default_factory=RiskReport)
    warnings: list[str] = Field(default_factory=list)
    vm: dict | None = None  # §8.1: {image_version, boot_ms} (microVM only)
    replay: ReportReplay | None = None  # how to repeat this run (D42)
    sandboxlab_exit_code: int = 0
    error: str | None = None
    # Static (pre-execution) evidence about the program file itself and a
    # plain-language summary derived from captured evidence. Both additive.
    static: dict | None = None
    explanation: list[str] = Field(default_factory=list)
