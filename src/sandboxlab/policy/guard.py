"""Filesystem path confinement with explicit traversal/symlink checks."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from ._paths import canonical_path, reject_parent_parts
from .errors import PathSecurityError


class PathGuard:
    """Confine paths to a non-root directory and reject every symlink component."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        root_path = canonical_path(root, reject_root=True)
        try:
            info = root_path.lstat()
        except OSError as exc:
            raise PathSecurityError(
                f"Cannot inspect guard root {root_path}: {exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise PathSecurityError(
                "Guard root must be a real directory, not a symlink"
            )
        self.root = root_path
        self._root_identity = (info.st_dev, info.st_ino)

    def _candidate(self, path: str | os.PathLike[str]) -> tuple[Path, tuple[str, ...]]:
        raw = Path(path)
        reject_parent_parts(raw)
        candidate = Path(os.path.abspath(raw if raw.is_absolute() else self.root / raw))
        try:
            relative = candidate.relative_to(self.root)
        except ValueError as exc:
            raise PathSecurityError(f"Path escapes guard root: {path}") from exc
        if not relative.parts:
            raise PathSecurityError("The guard root itself is not a valid file target")
        return candidate, relative.parts

    def resolve(
        self, path: str | os.PathLike[str], *, must_exist: bool = False
    ) -> Path:
        """Resolve within root without following symlinks or creating anything."""
        candidate, parts = self._candidate(path)
        self._check_root_identity()
        current = self.root
        for index, part in enumerate(parts):
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                if must_exist or index != len(parts) - 1:
                    raise PathSecurityError(f"Path does not exist: {current}") from None
                break
            except OSError as exc:
                raise PathSecurityError(f"Cannot inspect {current}: {exc}") from exc
            if stat.S_ISLNK(info.st_mode):
                raise PathSecurityError(f"Symbolic links are not allowed: {current}")
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise PathSecurityError(f"Path parent is not a directory: {current}")
        return candidate

    def _check_root_identity(self) -> None:
        try:
            info = self.root.lstat()
        except OSError as exc:
            raise PathSecurityError(f"Cannot inspect guard root: {exc}") from exc
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            or (info.st_dev, info.st_ino) != self._root_identity
        ):
            raise PathSecurityError(
                "Guard root was replaced or is no longer a real directory"
            )
