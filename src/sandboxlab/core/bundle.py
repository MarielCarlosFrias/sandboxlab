"""Bundles: run a whole FOLDER (a game, an app, a jar) instead of one file.

Until now the SandboxLab staged only the program file itself into
``/sandbox``. Real programs usually need their companions: a Ren'Py game
needs its ``lib/`` folder, an Electron app needs its ``resources/``, a
Java program needs its ``.jar`` and libraries. Those runs failed with
cryptic errors inside the sandbox.

A *bundle* is a directory that is copied read-only into ``/sandbox`` as a
whole, together with the entry point that is actually executed. The
directory never becomes writable: the program still only writes to
``/work``.

Everything here is pure or filesystem-only (no sandboxing decisions) so
it can be unit tested without bwrap.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .errors import InvalidRequestError

#: Maximum size of a bundle (copied into the sandbox on every run).
MAX_BUNDLE_BYTES = 512 * 1024 * 1024
#: Maximum number of files in a bundle.
MAX_BUNDLE_FILES = 20_000

#: Names tried, in order, when the entry point is not given.
ENTRY_CANDIDATES = (
    "run.sh",
    "start.sh",
    "launch.sh",
    "start.py",
    "main.py",
    "app.py",
    "play.py",
    "launcher.sh",
    "run",
)


def is_bundle(path: Path) -> bool:
    """True when the target is a directory (a bundle) instead of a file."""
    try:
        return Path(path).is_dir()
    except OSError:
        return False


def _safe_relative(root: Path, candidate: Path) -> Path:
    """Relative path of `candidate` inside `root` (refuses escapes)."""
    resolved_root = root.resolve()
    resolved = candidate.resolve()
    try:
        rel = resolved.relative_to(resolved_root)
    except ValueError as exc:
        raise InvalidRequestError(
            f"O ponto de entrada '{candidate}' está fora da pasta "
            f"'{root}'."
        ) from exc
    if not rel.parts or ".." in rel.parts:
        raise InvalidRequestError(
            f"O ponto de entrada '{candidate}' não é válido dentro de '{root}'."
        )
    return rel


def detect_entrypoint(root: Path, explicit: str | None = None) -> Path:
    """Which file of the bundle to run (relative to `root`).

    Order: the explicit `--entrypoint`, a file with the same name as the
    folder, the well-known launcher names, a single executable file.
    """
    root = Path(root)
    if explicit:
        candidate = Path(explicit)
        if candidate.is_absolute():
            rel = _safe_relative(root, candidate)
        else:
            rel = _safe_relative(root, root / candidate)
        if not (root / rel).is_file():
            raise InvalidRequestError(
                f"O ponto de entrada '{explicit}' não existe dentro de "
                f"'{root}'."
            )
        return rel

    same_name = root / root.name
    if same_name.is_file():
        return Path(root.name)

    for name in ENTRY_CANDIDATES:
        if (root / name).is_file():
            return Path(name)

    executables = [
        p for p in sorted(root.iterdir())
        if p.is_file() and os.access(p, os.X_OK)
    ]
    if len(executables) == 1:
        return Path(executables[0].name)

    raise InvalidRequestError(
        f"Não consigo adivinhar o que executar dentro de '{root.name}'. "
        "Indica com --entrypoint (ex.: --entrypoint run.sh). Candidatos "
        "habituais: " + ", ".join(ENTRY_CANDIDATES[:5]) + "."
    )


def bundle_stats(root: Path) -> tuple[int, int]:
    """(total bytes, number of files) of a directory."""
    total = 0
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                if path.is_symlink():
                    continue
                total += path.stat().st_size
            except OSError:
                continue
            count += 1
    return total, count


def check_bundle_size(
    root: Path,
    max_bytes: int = MAX_BUNDLE_BYTES,
    max_files: int = MAX_BUNDLE_FILES,
) -> None:
    """Refuse bundles that are too big (fail closed, clear message).

    The limits come from the settings (core/settings.py): the user or an
    AI agent can raise them. With overlayfs the folder is not copied, so
    the size limit does not apply at all (D32).
    """
    total, count = bundle_stats(root)
    if total > max_bytes:
        raise InvalidRequestError(
            f"A pasta '{root.name}' tem {total / (1024 * 1024):.0f} MB — o "
            f"limite atual é {max_bytes // (1024 * 1024)} MB. "
            "Muda-o nas definições (max_bundle_bytes) ou usa um kernel com "
            "overlayfs (sem cópia, sem limite)."
        )
    if count > max_files:
        raise InvalidRequestError(
            f"A pasta '{root.name}' tem {count} ficheiros — o limite é "
            f"{max_files} (definições: max_bundle_files)."
        )


def stage_bundle(root: Path, dest: Path, entry: Path) -> Path:
    """Copy the whole folder into `dest` and return the staged entry point.

    The copy keeps the internal structure and the symlinks (inside the
    sandbox an absolute symlink points at the sandbox itself, never at the
    host).
    """
    root = Path(root)
    dest = Path(dest)
    staged_root = dest / root.name
    if staged_root.exists():
        shutil.rmtree(staged_root, ignore_errors=True)
    shutil.copytree(root, staged_root, symlinks=True, dirs_exist_ok=False)
    staged_entry = staged_root / entry
    if not staged_entry.is_file():
        raise InvalidRequestError(
            f"O ponto de entrada '{entry}' desapareceu ao copiar a pasta."
        )
    return staged_entry
