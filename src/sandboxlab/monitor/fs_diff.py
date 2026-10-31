"""Filesystem diff monitor: files created/modified/deleted with size+hash
(spec section 10). Snapshot uses sha256; the diff compares two snapshots."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ..core.models import FileDiff, FileEntry

MAX_FILES_IN_DIFF = 10_000
_HASH_CHUNK = 65536


def _hash_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(_HASH_CHUNK):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def snapshot_dir(root: Path) -> dict[str, tuple[int, str]]:
    """Map relative path -> (size, sha256) for every regular file."""
    snapshot: dict[str, tuple[int, str]] = {}
    if not root.is_dir():
        return snapshot
    for path in root.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink():
                rel = path.relative_to(root).as_posix()
                snapshot[rel] = (path.stat().st_size, _hash_file(path))
        except OSError:
            continue
    return snapshot


def diff_snapshots(
    before: dict[str, tuple[int, str]],
    after: dict[str, tuple[int, str]],
) -> FileDiff:
    created: list[FileEntry] = []
    modified: list[FileEntry] = []
    deleted: list[str] = []

    for rel, (size, digest) in sorted(after.items()):
        if rel not in before:
            created.append(FileEntry(path=rel, size_bytes=size, sha256=digest))
        elif before[rel] != (size, digest):
            modified.append(FileEntry(path=rel, size_bytes=size, sha256=digest))
    for rel in sorted(before):
        if rel not in after:
            deleted.append(rel)

    truncated = False
    total = len(created) + len(modified) + len(deleted)
    if total > MAX_FILES_IN_DIFF:
        truncated = True
        created = created[: MAX_FILES_IN_DIFF // 3]
        modified = modified[: MAX_FILES_IN_DIFF // 3]
        deleted = deleted[: MAX_FILES_IN_DIFF // 3]
    return FileDiff(
        created=created, modified=modified, deleted=deleted, truncated=truncated
    )


def diff_dirs(before: dict[str, tuple[int, str]], current_root: Path) -> FileDiff:
    return diff_snapshots(before, snapshot_dir(current_root))
