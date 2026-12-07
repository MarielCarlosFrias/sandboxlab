"""Capability probe entry point with on-disk cache (spec section 7).

The probe itself is platform-specific (probe/linux.py, probe/windows.py);
the core never branches on the platform directly.

The cache is keyed by an **environment fingerprint**: the same user can
run the SandboxLab inside a container (where, for example, the setuid bit
of bwrap is ignored) and on the host (where it is honoured) — the
capabilities are NOT the same, so the cache must not be shared blindly
(D35).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

from ..core.config import probe_cache_path
from ..core.models import Capabilities

PROBE_VERSION = 3  # bump to invalidate the cache on probe changes


def _fingerprint() -> str:
    """A digest of everything that can change the probe's answer.

    uid/euid (root vs user), the bwrap binary and its mode (setuid or
    not!), no_new_privs, the kernel release and the machine.
    """
    parts: list[str] = [sys.platform]
    # os.uname()/getuid() do not exist on Windows.
    uname = getattr(os, "uname", None)
    if uname is not None:
        info = uname()
        parts += [info.release, info.machine]
    parts += [
        str(getattr(os, "getuid", lambda: -1)()),
        str(getattr(os, "geteuid", lambda: -1)()),
    ]
    # no_new_privs changes whether a setuid binary is really privileged.
    try:
        with open("/proc/self/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("NoNewPrivs:"):
                    parts.append(line.strip())
                    break
    except OSError:
        parts.append("NoNewPrivs:?")
    # The bwrap binary: its path AND its mode (a setuid bwrap behaves
    # differently from a normal one).
    import shutil

    bwrap = shutil.which("bwrap")
    if bwrap:
        parts.append(bwrap)
        try:
            st = os.stat(bwrap)
            parts.append(f"{st.st_mode:o}:{st.st_uid}")
        except OSError:
            pass
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def get_capabilities(refresh: bool = False) -> Capabilities:
    """Return capabilities, using the cache when valid."""
    cache_file = probe_cache_path()
    fingerprint = _fingerprint()
    if not refresh and cache_file.is_file():
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            if (
                data.get("probe_version") == PROBE_VERSION
                and data.get("platform") == sys.platform
                and data.get("fingerprint") == fingerprint
            ):
                return Capabilities(**data["capabilities"])
        except (OSError, ValueError, TypeError, KeyError):
            data = {}  # cache inválida: refazer o probe

    if sys.platform.startswith("linux"):
        from .linux import probe as do_probe

        caps = do_probe()
    elif sys.platform.startswith("win"):
        from .windows import probe as do_probe

        caps = do_probe()
    else:
        caps = Capabilities()

    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(
            json.dumps(
                {
                    "probe_version": PROBE_VERSION,
                    "platform": sys.platform,
                    "fingerprint": fingerprint,
                    "capabilities": caps.model_dump(mode="json"),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    except OSError:
        pass  # cache is best-effort

    return caps
