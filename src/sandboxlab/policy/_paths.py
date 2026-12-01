"""Strict path and host normalization shared by policy components."""

from __future__ import annotations

import ipaddress
import os
import stat
from pathlib import Path

from .errors import PathSecurityError, PolicyConfigError


def reject_parent_parts(path: Path) -> None:
    if ".." in path.parts:
        raise PathSecurityError(f"Parent traversal ('..') is not allowed: {path}")


def canonical_path(
    value: str | os.PathLike[str],
    *,
    base: str | os.PathLike[str] | None = None,
    reject_root: bool = False,
) -> Path:
    """Return a lexical absolute path without parent traversal or symlinks.

    Existing components are inspected with lstat. Missing leaf components are
    allowed so policies can describe files that will be created later.
    """
    try:
        raw = Path(value)
    except (TypeError, ValueError) as exc:
        raise PathSecurityError(f"Invalid path: {value!r}") from exc
    if "\x00" in os.fspath(raw):
        raise PathSecurityError("Paths containing NUL are not allowed")
    reject_parent_parts(raw)
    if not raw.is_absolute():
        raw = (Path(base) if base is not None else Path.cwd()) / raw
    reject_parent_parts(raw)
    absolute = Path(os.path.abspath(raw))
    if reject_root and absolute == Path(absolute.anchor):
        raise PathSecurityError("The filesystem root is not a valid path scope")

    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            break
        except OSError as exc:
            raise PathSecurityError(
                f"Cannot inspect path component {current}: {exc}"
            ) from exc
        if stat.S_ISLNK(mode):
            raise PathSecurityError(f"Symbolic links are not allowed: {current}")
    return absolute


def normalize_host(value: str, *, wildcard: bool = False) -> str:
    """Normalize a DNS name/IP address; never accept a URL or host:port."""
    if not isinstance(value, str):
        raise PolicyConfigError("host must be a string")
    host = value.strip().lower().rstrip(".")
    has_wildcard = host.startswith("*.")
    if has_wildcard:
        if not wildcard:
            raise PolicyConfigError("A wildcard host is not valid in a request")
        host = host[2:]
    if (
        not host
        or any(char in host for char in "/\\@:")
        or any(char.isspace() for char in host)
    ):
        raise PolicyConfigError(f"Invalid host: {value!r}")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PolicyConfigError(f"Invalid host: {value!r}") from exc
    if len(ascii_host) > 253 or any(not label for label in ascii_host.split(".")):
        raise PolicyConfigError(f"Invalid host: {value!r}")
    return ("*." if has_wildcard else "") + ascii_host


def host_matches(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host != pattern[2:]
    return host == pattern
