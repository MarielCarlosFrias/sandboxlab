"""Network monitor (spec section 10).

With --unshare-net the program has no network; attempts are recorded via
strace filtered to connect/sendto. Repeated events to the same destination
are aggregated into one entry with a count (spec section 2.1.5).
"""

from __future__ import annotations

import re
import shutil

from ..core.models import NetworkAttempt

_CONNECT_RE = re.compile(
    r'connect\([^)]*?sin_port=htons\((\d+)\)[^)]*?inet_addr\("([\d.]+)"\)'
)
_SENDTO_RE = re.compile(
    r'sendto\([^)]*?sin_port=htons\((\d+)\)[^)]*?inet_addr\("([\d.]+)"\)'
)
_INET6_RE = re.compile(
    r'(?:connect|sendto)\([^)]*?sin6_port=htons\((\d+)\)[^)]*?inet_pton\(AF_INET6, "([0-9a-fA-F:]+)"'
)

STRACE_LOG_NAME = ".sandboxlab_strace.log"


def strace_available() -> bool:
    return shutil.which("strace") is not None


def strace_wrapper(log_path_inside: str) -> list[str]:
    """Prefix to wrap the sandboxed command with strace (write into the
    writable area so the host can read it afterwards)."""
    return [
        "strace",
        "-f",
        "-qq",
        "-tt",
        "-e",
        "trace=connect,sendto",
        "-o",
        log_path_inside,
    ]


def parse_attempts(text: str) -> list[NetworkAttempt]:
    """Parse strace output into aggregated NetworkAttempt entries."""
    agg: dict[tuple[str, int], NetworkAttempt] = {}
    for line in text.splitlines():
        match = (
            _CONNECT_RE.search(line)
            or _SENDTO_RE.search(line)
            or _INET6_RE.search(line)
        )
        if not match:
            continue
        port, dest = int(match.group(1)), match.group(2)
        key = (dest, port)
        if key in agg:
            agg[key].count += 1
        else:
            agg[key] = NetworkAttempt(
                destination=dest, port=port, protocol="tcp", count=1
            )
    return list(agg.values())
