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

from ..core.models import SyscallTraceRecord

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


#: Full traces are grouped by (name, errno), so their size does not grow with
#: the number of calls. These caps bound the number of groups and the example
#: fields retained from strace, respectively.
MAX_SYSCALL_TRACE_ENTRIES = 512
MAX_SYSCALL_TRACE_VALUE_CHARS = 1024

_TRACE_PID_RE = re.compile(r"^\s*(?:\[pid\s+(\d+)\]|(\d+))\s+")
_TRACE_TS_RE = re.compile(r"^\d+:\d+:\d+(?:\.\d+)?\s+")
_TRACE_CALL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\(")
_TRACE_RESUMED_RE = re.compile(r"<\.\.\.\s+([A-Za-z_][A-Za-z0-9_]*)\s+resumed>(.*)")
_TRACE_ERROR_RE = re.compile(r"^(-?\d+)\s+([A-Z][A-Z0-9_]+)\b")
_TRACE_INT_RE = re.compile(r"^-?\d+(?:\s+|$)")


_TRACE_BOUNDARY_RE = re.compile(r"\)\s+=\s+")


def _trace_result_boundary(rest: str) -> re.Match[str] | None:
    matches = list(_TRACE_BOUNDARY_RE.finditer(rest))
    return matches[-1] if matches else None


def _trace_pid_and_body(line: str) -> tuple[int | None, str]:
    match = _TRACE_PID_RE.match(line)
    if match:
        pid = int(match.group(1) or match.group(2))
        body = line[match.end() :]
    else:
        pid = None
        body = line.lstrip()
    return pid, _TRACE_TS_RE.sub("", body, count=1)


def _trace_result(value: str) -> tuple[int | str | None, str | None]:
    value = value.strip()
    error = _TRACE_ERROR_RE.match(value)
    if error:
        return int(error.group(1)), error.group(2)
    if _TRACE_INT_RE.match(value):
        return int(value.split(None, 1)[0]), None
    return value or None, None


def parse_syscall_trace(
    text: str,
    limit: int = MAX_SYSCALL_TRACE_ENTRIES,
    value_limit: int = MAX_SYSCALL_TRACE_VALUE_CHARS,
) -> tuple[list[SyscallTraceRecord], bool]:
    """Parse a full strace log into bounded ``(name, errno)`` groups.

    ``count`` includes all calls in a group. ``args``, ``result`` and ``pid``
    are a representative (the first observed call), not per-call history.
    Unfinished calls are retained with ``result=None``; resumed calls are
    joined to their unfinished arguments whenever strace supplies both parts.

    The boolean is true when groups were omitted or an example value was
    clipped. It never means that the dangerous-syscall lists were truncated.
    """
    groups: dict[tuple[str, str | None], SyscallTraceRecord] = {}
    pending: dict[tuple[int | None, str], str] = {}
    truncated = False
    value_limit = max(1, int(value_limit))

    def clip(value: str) -> str:
        nonlocal truncated
        if len(value) <= value_limit:
            return value
        truncated = True
        return value[: value_limit - 1] + "…"

    def add(pid: int | None, name: str, args: str, raw_result: str) -> None:
        result, errno = _trace_result(raw_result)
        key = (name, errno)
        previous = groups.get(key)
        if previous is not None:
            previous.count += 1
            return
        groups[key] = SyscallTraceRecord(
            name=name,
            args=clip(args.strip()),
            result=clip(result) if isinstance(result, str) else result,
            errno=errno,
            pid=pid,
        )

    for line in text.splitlines():
        pid, body = _trace_pid_and_body(line)
        call = _TRACE_CALL_RE.match(body)
        if call:
            name = call.group(1)
            rest = body[call.end() :]
            if rest.endswith("<unfinished ...>"):
                args = rest[: -len("<unfinished ...>")].rstrip()
                pending[(pid, name)] = args
                continue
            boundary = _trace_result_boundary(rest)
            if boundary is not None:
                add(pid, name, rest[: boundary.start()], rest[boundary.end() :])
            continue

        resumed = _TRACE_RESUMED_RE.match(body)
        if not resumed:
            continue
        name = resumed.group(1)
        rest = resumed.group(2)
        boundary = _trace_result_boundary(rest)
        if boundary is None:
            continue
        initial = pending.pop((pid, name), None)
        args = (
            rest[: boundary.start()]
            if initial is None
            else initial + rest[: boundary.start()]
        )
        if initial is None:
            args = "<resumed>" + args
        add(pid, name, args, rest[boundary.end() :])

    # A killed process can leave a syscall unfinished forever. Keep the
    # observed attempt instead of silently dropping it; its result is unknown.
    for (pid, name), args in pending.items():
        add(pid, name, args, "")

    ordered = sorted(groups.values(), key=lambda item: (item.name, item.errno or ""))
    limit = max(0, int(limit))
    if len(ordered) > limit:
        truncated = True
    return ordered[:limit], truncated
