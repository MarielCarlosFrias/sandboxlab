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
    lexical_root = Path(os.path.abspath(root))
    lexical_candidate = Path(os.path.abspath(candidate))
    try:
        rel = lexical_candidate.relative_to(lexical_root)
    except ValueError as exc:
        raise InvalidRequestError(
            f"O ponto de entrada '{candidate}' está fora da pasta '{root}'."
        ) from exc
    if not rel.parts or ".." in rel.parts:
        raise InvalidRequestError(
            f"O ponto de entrada '{candidate}' não é válido dentro de '{root}'."
        )

    # Resolving first would hide an entrypoint symlink and could make a later
    # chmod follow the staged absolute symlink back to a host file. Refuse a
    # symlink in every component, even when its target stays inside root.
    current = lexical_root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise InvalidRequestError(
                f"O ponto de entrada '{candidate}' não pode conter ligações simbólicas."
            )

    # Keep the resolved containment check as defence against a component
    # changing between the lexical check and the copy.
    resolved_root = root.resolve()
    resolved = candidate.resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError as exc:
        raise InvalidRequestError(
            f"O ponto de entrada '{candidate}' está fora da pasta '{root}'."
        ) from exc
    return rel


def detect_entrypoint(root: Path, explicit: str | None = None) -> Path:
    """Which file of the bundle to run (relative to `root`).

    Order: the explicit `--entrypoint`, a file with the same name as the
    folder, the well-known launcher names, a single executable file.
    """
    root = Path(root)
    if root.is_symlink():
        raise InvalidRequestError(
            f"A pasta do bundle '{root}' não pode ser uma ligação simbólica."
        )
    if explicit:
        candidate = Path(explicit)
        if candidate.is_absolute():
            rel = _safe_relative(root, candidate)
        else:
            rel = _safe_relative(root, root / candidate)
        if not (root / rel).is_file():
            raise InvalidRequestError(
                f"O ponto de entrada '{explicit}' não existe dentro de '{root}'."
            )
        return rel

    same_name = root / root.name
    if same_name.is_file() and not same_name.is_symlink():
        return Path(root.name)

    for name in ENTRY_CANDIDATES:
        candidate = root / name
        if candidate.is_file() and not candidate.is_symlink():
            return Path(name)

    executables = [
        p
        for p in sorted(root.iterdir())
        if not p.is_symlink() and p.is_file() and os.access(p, os.X_OK)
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
    if root.is_symlink() or dest.is_symlink():
        raise InvalidRequestError(
            "A origem e o destino do bundle não podem ser ligações simbólicas."
        )
    entry = _safe_relative(root, root / entry)
    if not (root / entry).is_file():
        raise InvalidRequestError(
            f"O ponto de entrada '{entry}' não existe dentro de '{root}'."
        )

    staged_root = dest / root.name
    if staged_root.is_symlink():
        raise InvalidRequestError(
            "O destino do bundle não pode ser uma ligação simbólica."
        )
    if staged_root.exists():
        shutil.rmtree(staged_root, ignore_errors=True)
    shutil.copytree(root, staged_root, symlinks=True, dirs_exist_ok=False)
    staged_entry = staged_root / entry
    # Validate again after copying: a source replaced by a symlink during the
    # copy must never be returned for the backend's subsequent chmod.
    _safe_relative(staged_root, staged_entry)
    if not staged_entry.is_file():
        raise InvalidRequestError(
            f"O ponto de entrada '{entry}' desapareceu ao copiar a pasta."
        )
    return staged_entry
