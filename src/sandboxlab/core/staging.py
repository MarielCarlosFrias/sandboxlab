"""Staging cache (spec fase 8: «cache de snapshots»).

Repeated runs of the same binary + inputs reuse a content-addressed
cache under <data_dir>/staging/. Cache population used to hardlink the
original and staging used to hardlink the cache. That made the backend's
chmod(0755) change both the source and every other staged copy.

Both boundaries now use private-inode copies. A copy is installed with an
atomic replace, so even a pre-existing hardlink/symlink at the destination is
never opened for writing.

The cache is bounded: only the N most recent entries are kept.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from pathlib import Path

from ..core.config import data_dir
from .errors import InvalidRequestError

CACHE_SUBDIR = "staging"
MAX_CACHE_ENTRIES = 50
_HASH_CHUNK = 1 << 16


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    if path.is_symlink():
        return "unreadable"
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(_HASH_CHUNK):
                h.update(chunk)
    except OSError:
        return "unreadable"
    return h.hexdigest()


def cache_key(binary: Path, input_files: list[Path]) -> str:
    """Content-addressed key: binary hash + sorted input (name, hash)."""
    parts = [_sha256(binary)]
    for f in sorted(input_files, key=lambda p: p.name):
        parts.append(f"{f.name}:{_sha256(f)}")
    joined = "|".join(parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:24]


def _cache_root() -> Path:
    root = data_dir() / CACHE_SUBDIR
    root.mkdir(parents=True, exist_ok=True)
    return root


def _copy_private(src: Path, dest: Path) -> None:
    """Copy *src* to a new inode and atomically install it at *dest*.

    copy2(src, dest) alone is insufficient: if dest is an existing hardlink
    it writes through to every name of that inode, and if it is a symlink it
    follows the link. Copying to a private temporary file and replacing the
    directory entry avoids both cases. It also means a later chmod of a
    staged executable cannot modify the source or cache.
    """
    if src.is_symlink():
        raise InvalidRequestError("Ligações simbólicas não são permitidas.")

    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp-", dir=str(dest.parent))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        shutil.copy2(src, tmp)
        os.replace(tmp, dest)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _prune(keep: int | None = None) -> None:
    keep = keep or MAX_CACHE_ENTRIES  # read at call time (tests patch it)
    root = _cache_root()
    try:
        entries = [
            d for d in root.iterdir() if d.is_dir() and not d.name.startswith(".tmp-")
        ]
    except OSError:
        return
    try:
        entries.sort(key=lambda d: d.stat().st_mtime, reverse=True)
    except OSError:
        return  # a concurrent prune touched the entries; skip this round
    for old in entries[keep:]:
        shutil.rmtree(old, ignore_errors=True)


def _cache_complete(cached_dir: Path, binary: Path, input_files: list[Path]) -> bool:
    """True only when every expected file is present in the cache entry.

    Guards against reading a HALF-BUILT entry while another thread is
    populating it (the parallel-runs race found by the escape suite).
    """
    if cached_dir.is_symlink() or not cached_dir.is_dir():
        return False
    names = {binary.name, *(f.name for f in input_files)}
    return all(
        not (cached_dir / name).is_symlink() and (cached_dir / name).is_file()
        for name in names
    )


def stage_with_cache(binary: Path, input_files: list[Path], dest_dir: Path) -> str:
    """Populate dest_dir with private-inode copies from the cache.

    Returns the cache key used. The staged files in dest_dir are the ones
    the sandbox will mount read-only.

    Concurrency: cache entries are built in a temp dir and published with a
    single atomic rename, so parallel runs either miss the cache (and race
    safely) or see a COMPLETE entry. Anything less falls back to copying
    directly from the originals — staging must never fail a run.
    """
    key = cache_key(binary, input_files)
    root = _cache_root()
    cached_dir = root / key

    if not _cache_complete(cached_dir, binary, input_files):
        import uuid

        tmp = root / f".tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        try:
            tmp.mkdir()
            # Never hardlink the caller's files into the cache: the cache
            # must own its inodes from the moment the entry is published.
            _copy_private(binary, tmp / binary.name)
            for src in input_files:
                _copy_private(src, tmp / src.name)
            try:
                os.rename(tmp, cached_dir)  # atomic publish
            except OSError:
                shutil.rmtree(tmp, ignore_errors=True)  # another thread won
        except OSError:
            shutil.rmtree(tmp, ignore_errors=True)

    if _cache_complete(cached_dir, binary, input_files):
        try:
            os.utime(cached_dir, None)  # LRU refresh for pruning
            names = [binary.name, *(f.name for f in input_files)]
            for name in names:
                # The backend chmods the staged binary. A private inode
                # keeps that metadata change out of the shared cache.
                _copy_private(cached_dir / name, dest_dir / name)
            _prune()
            return key
        except OSError:
            pass  # fall through to a direct copy

    _copy_direct(binary, input_files, dest_dir)
    return key


def _copy_direct(binary: Path, input_files: list[Path], dest_dir: Path) -> None:
    """Last-resort copy with the same private-inode guarantee as the cache."""
    for src in (binary, *input_files):
        _copy_private(src, dest_dir / src.name)


def clear_cache() -> int:
    """Delete the whole staging cache. Returns freed entries count."""
    root = data_dir() / CACHE_SUBDIR
    if not root.is_dir():
        return 0
    count = sum(1 for d in root.iterdir() if d.is_dir())
    shutil.rmtree(root, ignore_errors=True)
    return count
