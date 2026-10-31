"""Sanitization of untrusted program output (spec sections 2, 11, 16).

Everything the program wrote is data, never instructions: control
characters are stripped, text is truncated, and consumers must always
see it through ReportOutput (which carries untrusted=True).
"""

from __future__ import annotations

import re

_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"  # keep \n and \t
    r"|\x1b\[[0-9;]*[A-Za-z]"            # strip ANSI escape sequences
)

MAX_FIELD_CHARS = 200_000


def sanitize_text(data: bytes, max_chars: int = MAX_FIELD_CHARS) -> tuple[str, bool]:
    """Decode, strip control sequences, truncate. Returns (text, truncated)."""
    text = data.decode("utf-8", errors="replace")
    text = _CONTROL_RE.sub("", text)
    truncated = False
    if len(text) > max_chars:
        text = text[:max_chars] + "\n[... truncado pelo SandboxLab ...]"
        truncated = True
    return text, truncated


_PATH_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f]|\.\.")


def sanitize_path(name: str, max_len: int = 255) -> str:
    """Make a file name safe to display/store (no control chars, no '..')."""
    name = _PATH_UNSAFE_RE.sub("", name)
    return name[:max_len]
