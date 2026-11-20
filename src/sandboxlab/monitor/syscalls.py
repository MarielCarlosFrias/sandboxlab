"""Syscall observation (fase 8).

The strace layer (OUTSIDE the sandbox, host-side log) records the syscalls
the program attempts when the profile sets monitor_syscalls=true. Syscalls
that FAIL with EPERM/EACCES/ENOSYS are aggregated into
`report.syscalls_blocked` — observed evidence, with counts, capped.

Honesty (spec §2.3, §10): this OBSERVES and reports; it does not claim to
block anything. Full seccomp user-notify supervision remains future work
(documented in docs/DECISIONS.md).
"""

from __future__ import annotations

import re

# Syscalls worth watching: process/namespace/mount/credential surfaces.
DANGEROUS_SYSCALLS = {
    "execve",
    "execveat",
    "fork",
    "vfork",
    "clone",
    "clone3",
    "ptrace",
    "mount",
    "umount2",
    "bpf",
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "setns",
    "unshare",
    "init_module",
    "finit_module",
    "delete_module",
    "keyctl",
    "perf_event_open",
    "memfd_create",
    "mknod",
    "open_by_handle_at",
    "name_to_handle_at",
}

BASE_TRACE = {"connect", "sendto"}

#: Syscalls that show WHICH data the program uses.
FILE_TRACE = {"openat", "open", "stat", "newfstatat", "readlink"}

# The log lines look like: "<pid> [<timestamp>] syscall(args) = result".
_TS = r"(?:\d+:\d+:\d+(?:\.\d+)?\s+)?"

_FAIL_RE = re.compile(
    rf"^\s*(?:\d+\s+)?{_TS}([A-Za-z_][A-Za-z0-9_]*)\([^)]*\)\s*=\s*-1\s+"
    r"(EPERM|EACCES|ENOSYS)\b"
)

MAX_BLOCKED_ENTRIES = 100


def syscall_trace_set(monitor_syscalls: bool, monitor_files: bool = False) -> str:
    """The `-e trace=` set for the strace layer."""
    names = set(BASE_TRACE)
    if monitor_syscalls:
        names |= DANGEROUS_SYSCALLS
    if monitor_files:
        names |= FILE_TRACE
    return ",".join(sorted(names))


#: Paths that matter for the user: the program's own data (the bundle /
#: inputs) and the writable area. The system files (/usr/lib/...) are
#: noise.
_INTERESTING_PREFIXES = ("/sandbox", "/work", "/inputs", "/home", "/root")

_OPEN_RE = re.compile(r'open(?:at)?\([^)]*?"([^"]+)"')
_STAT_RE = re.compile(r'(?:newfstatat|stat|readlink)\([^)]*?"([^"]+)"')


def parse_accessed_files(text: str, limit: int = 400) -> tuple[list[str], bool]:
    """Which data files the program touched (from the strace log).

    Returns (paths, truncated). Only the paths inside the sandbox that
    carry the program's data are interesting; the system libraries are
    filtered out.
    """
    seen: list[str] = []
    known: set[str] = set()
    truncated = False
    for line in text.splitlines():
        match = _OPEN_RE.search(line) or _STAT_RE.search(line)
        if not match:
            continue
        path = match.group(1)
        if not any(path.startswith(p) for p in _INTERESTING_PREFIXES):
            continue
        if path in known:
            continue
        known.add(path)
        if len(seen) >= limit:
            truncated = True
            break
        seen.append(path)
    return seen, truncated


_OK_RE = re.compile(
    rf"^\s*(?:\d+\s+)?{_TS}([A-Za-z_][A-Za-z0-9_]*)\([^)]*\)\s*=\s*(-?\d+)"
)


_PID_RE = re.compile(r"^\s*(\d+)\s")


def filter_by_pid(text: str, pid: int | None) -> str:
    """Keep only the lines of the sandboxed PROGRAM.

    The strace layer wraps bwrap, so the log also contains bwrap's own
    setup (as root: its mounts, its unshares). Those are NOT the
    program's behaviour — the child's pid (from --json-status-fd) is the
    boundary.
    """
    if not pid:
        return text
    kept: list[str] = []
    for line in text.splitlines():
        m = _PID_RE.match(line)
        if m and int(m.group(1)) != pid:
            continue
        kept.append(line)
    return "\n".join(kept)


def filter_from_program_exec(text: str, program_path: str | None) -> str:
    """Keep only the lines from the PROGRAM's execve onwards.

    bwrap's own setup (its mounts, as root) happens in the same process
    that later execs the program: the boundary is the execve of the
    program, not the pid.
    """
    if not program_path:
        return text
    lines = text.splitlines()
    needle = f'execve("{program_path}"'
    for index, line in enumerate(lines):
        if needle in line:
            return "\n".join(lines[index:])
    return text


def parse_executed_syscalls(text: str) -> list[str]:
    """The dangerous syscalls the program actually EXECUTED successfully.

    A successful `unshare` is not an escape by itself (it stays inside
    the sandbox's namespaces) but it is worth showing: the report must
    not hide it (honesty, §2.3).
    """
    counts: dict[str, int] = {}
    for line in text.splitlines():
        m = _OK_RE.match(line)
        if not m:
            continue
        name, ret = m.group(1), m.group(2)
        if name not in DANGEROUS_SYSCALLS:
            continue
        if ret.startswith("-"):
            continue  # failed: it is in the "blocked" list
        counts[name] = counts.get(name, 0) + 1
    ordered = sorted(counts.items(), key=lambda kv: -kv[1])
    return [f"{name} ×{n}" if n > 1 else name for name, n in ordered][
        :MAX_BLOCKED_ENTRIES
    ]


def parse_failed_syscalls(text: str) -> list[str]:
    """Aggregate failed syscalls into 'name ×N' strings, capped."""
    counts: dict[str, int] = {}
    for line in text.splitlines():
        m = _FAIL_RE.match(line)
        if not m:
            continue
        name, err = m.group(1), m.group(2)
        counts[f"{name} ({err})"] = counts.get(f"{name} ({err})", 0) + 1
    ordered = sorted(counts.items(), key=lambda kv: -kv[1])
    return [f"{name} ×{n}" if n > 1 else name for name, n in ordered][
        :MAX_BLOCKED_ENTRIES
    ]
