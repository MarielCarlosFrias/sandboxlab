"""Profile loading from builtin TOML files and the user config dir.

Custom profiles cannot lower min_isolation_level below 2 unless the
caller passes allow_weak_isolation=True (spec section 9).
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from ..core.config import user_profiles_dir
from ..core.errors import InvalidRequestError
from ..core.models import Profile

BUILTIN_DIR = Path(__file__).parent / "builtin"

# Fields that may appear in a profile TOML file.
_ALLOWED_FIELDS = {
    "name",
    "description",
    "backend",
    "min_isolation_level",
    "network",
    "timeout_s",
    "memory_mb",
    "cpu_percent",
    "max_processes",
    "max_output_bytes",
    "fs_writable_paths",
    "monitor_syscalls",
}


def _load_toml(path: Path, builtin: bool) -> Profile:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise InvalidRequestError(f"Perfil inválido em {path}: {exc}") from exc

    unknown = set(data) - _ALLOWED_FIELDS
    if unknown:
        raise InvalidRequestError(
            f"Perfil {path}: campos desconhecidos: {', '.join(sorted(unknown))}"
        )
    if "name" not in data:
        data["name"] = path.stem
    try:
        profile = Profile(**data)
    except ValueError as exc:
        raise InvalidRequestError(f"Perfil inválido em {path}: {exc}") from exc
    profile.builtin = builtin
    return profile


def load_profiles() -> dict[str, Profile]:
    """Load builtin profiles plus user profiles (user overrides by name)."""
    profiles: dict[str, Profile] = {}
    for toml_file in sorted(BUILTIN_DIR.glob("*.toml")):
        p = _load_toml(toml_file, builtin=True)
        profiles[p.name] = p
    udir = user_profiles_dir()
    if udir.is_dir():
        for toml_file in sorted(udir.glob("*.toml")):
            p = _load_toml(toml_file, builtin=False)
            profiles[p.name] = p
    return profiles


def get_profile(name: str, allow_weak_isolation: bool = False) -> Profile:
    profiles = load_profiles()
    if name not in profiles:
        known = ", ".join(sorted(profiles))
        raise InvalidRequestError(f"Perfil '{name}' não existe. Conhecidos: {known}")
    profile = profiles[name]
    if (
        not profile.builtin
        and profile.min_isolation_level > 2
        and not allow_weak_isolation
    ):
        raise InvalidRequestError(
            f"O perfil personalizado '{name}' exige nível mínimo "
            f"{profile.min_isolation_level} (fraco). Use --allow-weak-isolation "
            "se aceitar o risco."
        )
    return profile
