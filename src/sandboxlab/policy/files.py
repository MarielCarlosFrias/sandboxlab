"""Byte-safe file operations confined by PathGuard and Policy."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

from .approvals import ApprovalManager
from .errors import (
    ApprovalRequiredError,
    FileLimitError,
    PathSecurityError,
    PolicyDeniedError,
)
from .guard import PathGuard
from .policy import Action, Decision, Policy


def _content_bytes(value: bytes | bytearray | memoryview | str, name: str) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes-like or str")


def _regular_file(path: Path) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise PathSecurityError(f"Symbolic links are not allowed: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise PathSecurityError(f"Only regular files are allowed: {path}")
    return info


def _signature(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class FileTools:
    """Minimal read/write/edit operations with policy and byte limits.

    ASK never creates or approves a request implicitly. The caller must first
    use ApprovalManager.request/approve and then pass approval_id explicitly.
    Writes use a private temporary inode and atomic replace, never following a
    destination symlink or modifying another hardlink to the old destination.
    """

    def __init__(
        self,
        root: PathGuard | str | os.PathLike[str],
        policy: Policy | None = None,
        approvals: ApprovalManager | None = None,
        *,
        max_bytes: int = 1024 * 1024,
    ) -> None:
        self.guard = root if isinstance(root, PathGuard) else PathGuard(root)
        self.policy = policy or Policy()
        self.approvals = approvals
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes must be an integer")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.max_bytes = max_bytes

    def _limit(self, requested: int | None) -> int:
        if requested is None:
            return self.max_bytes
        if isinstance(requested, bool) or not isinstance(requested, int):
            raise TypeError("max_bytes must be an integer")
        if requested <= 0 or requested > self.max_bytes:
            raise ValueError(
                "Per-operation max_bytes must be positive and no larger than the ceiling"
            )
        return requested

    def _authorize(
        self,
        action: Action,
        path: str | os.PathLike[str],
        approval_id: str | None,
        *,
        must_exist: bool,
    ) -> Path:
        resolved = self.guard.resolve(path, must_exist=must_exist)
        decision = self.policy.evaluate(action, path=resolved)
        if decision is Decision.DENY:
            raise PolicyDeniedError(f"{action.value.upper()} denied for {resolved}")
        if decision is Decision.ASK:
            if self.approvals is None or approval_id is None:
                raise ApprovalRequiredError(
                    "An explicit approved one-shot approval_id is required"
                )
            if not self.approvals.consume(approval_id, action, path=resolved):
                raise ApprovalRequiredError(
                    "Approval is missing, expired, consumed or out of scope"
                )
        return resolved

    @staticmethod
    def _read(path: Path, limit: int) -> tuple[bytes, tuple[int, int, int, int, int]]:
        before = _regular_file(path)
        if before.st_size > limit:
            raise FileLimitError(f"File exceeds {limit} bytes")
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            if path.is_symlink():
                raise PathSecurityError(
                    f"Symbolic links are not allowed: {path}"
                ) from exc
            raise
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise PathSecurityError(f"Only regular files are allowed: {path}")
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise PathSecurityError("File was replaced while it was being opened")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise FileLimitError(f"File exceeds {limit} bytes")
            after = os.fstat(descriptor)
            if _signature(before) != _signature(after):
                raise PathSecurityError("File changed while it was being read")
            # Verify the directory entry still names the inode that was read.
            if (after.st_dev, after.st_ino) != (
                _regular_file(path).st_dev,
                _regular_file(path).st_ino,
            ):
                raise PathSecurityError("File was replaced while it was being read")
            return data, _signature(after)
        finally:
            os.close(descriptor)

    @staticmethod
    def _atomic_replace(
        path: Path,
        data: bytes,
        expected: tuple[int, int, int, int, int] | None = None,
    ) -> None:
        try:
            before = _regular_file(path)
        except FileNotFoundError:
            before = None
        if expected is not None and (before is None or _signature(before) != expected):
            raise PathSecurityError(
                "File changed since it was read; refusing lost update"
            )
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", dir=path.parent
        )
        temporary = Path(temporary_name)
        replaced = False
        try:
            if before is not None:
                os.fchmod(descriptor, stat.S_IMODE(before.st_mode))
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(descriptor)
            current = None
            try:
                current = _regular_file(path)
            except FileNotFoundError:
                pass
            if before is None:
                if current is not None:
                    raise PathSecurityError("Destination appeared during write")
            elif current is None or _signature(current) != _signature(before):
                raise PathSecurityError("Destination changed during write")
            os.replace(temporary, path)
            replaced = True
            _regular_file(path)
        finally:
            os.close(descriptor)
            if not replaced:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass

    def read_file(
        self,
        path: str | os.PathLike[str],
        *,
        approval_id: str | None = None,
        max_bytes: int | None = None,
    ) -> bytes:
        limit = self._limit(max_bytes)
        resolved = self._authorize(Action.READ, path, approval_id, must_exist=True)
        data, _signature_after = self._read(resolved, limit)
        return data

    def write_file(
        self,
        path: str | os.PathLike[str],
        content: bytes | bytearray | memoryview | str,
        *,
        approval_id: str | None = None,
        max_bytes: int | None = None,
    ) -> Path:
        limit = self._limit(max_bytes)
        data = _content_bytes(content, "content")
        if len(data) > limit:
            raise FileLimitError(f"Content exceeds {limit} bytes")
        resolved = self._authorize(Action.WRITE, path, approval_id, must_exist=False)
        self._atomic_replace(resolved, data)
        return resolved

    def edit_file(
        self,
        path: str | os.PathLike[str],
        old: bytes | bytearray | memoryview | str,
        new: bytes | bytearray | memoryview | str,
        *,
        approval_id: str | None = None,
        max_bytes: int | None = None,
    ) -> Path:
        limit = self._limit(max_bytes)
        old_bytes = _content_bytes(old, "old")
        new_bytes = _content_bytes(new, "new")
        if not old_bytes:
            raise ValueError("old must not be empty")
        resolved = self._authorize(Action.EDIT, path, approval_id, must_exist=True)
        data, signature = self._read(resolved, limit)
        if data.count(old_bytes) != 1:
            raise ValueError("old must occur exactly once")
        updated = data.replace(old_bytes, new_bytes, 1)
        if len(updated) > limit:
            raise FileLimitError(f"Edited content exceeds {limit} bytes")
        self._atomic_replace(resolved, updated, expected=signature)
        return resolved
