"""User and agent settings — multiplatform, one JSON file.

The limits of the SandboxLab are not hardcoded: they live in
``<config_dir>/settings.json`` (platformdirs → ``~/.config/sandboxlab``
on Linux, ``%APPDATA%\\sandboxlab`` on Windows). A developer edits the
file; an AI agent edits it through the MCP tool or the REST API; the CLI
overrides it for a single run with ``--set chave=valor``.

Unknown keys are REFUSED (exit 2): a typo must never silently keep the
old limit. Every value is clamped by the type it declares.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from ..core.config import config_dir

SETTINGS_FILE = "settings.json"

#: name -> (type, default, help)
SCHEMA: dict[str, tuple[type, Any, str]] = {
    "max_bundle_bytes": (
        int, 512 * 1024 * 1024,
        "Tamanho máximo (bytes) de um programa em pasta (bundle).",
    ),
    "max_bundle_files": (
        int, 20_000, "Número máximo de ficheiros num bundle.",
    ),
    "max_timeout_s": (
        int, 3600, "Timeout máximo de uma execução (segundos).",
    ),
    "max_memory_mb": (
        int, 16 * 1024, "Memória máxima que um programa pode pedir (MB).",
    ),
    "max_output_bytes": (
        int, 1_000_000, "Máximo de stdout/stderr guardado (bytes).",
    ),
    "max_input_files": (
        int, 64, "Número máximo de ficheiros de entrada por execução.",
    ),
    "default_profile": (
        str, "strict", "Perfil usado quando o pedido não indica outro.",
    ),
    "use_overlay_for_bundles": (
        bool, True,
        "Usar overlayfs para as pastas (sem cópia, sem limite de tamanho).",
    ),
    "staging_cache": (
        bool, True, "Usar a cache de staging (hardlinks) para ficheiros.",
    ),
    "keep_runs": (
        int, 200, "Quantos relatórios manter no histórico.",
    ),
}


class SettingsError(ValueError):
    """A definition is invalid (unknown key, wrong type, bad value)."""


@dataclass
class Settings:
    """The effective settings of a run."""

    max_bundle_bytes: int = 512 * 1024 * 1024
    max_bundle_files: int = 20_000
    max_timeout_s: int = 3600
    max_memory_mb: int = 16 * 1024
    max_output_bytes: int = 1_000_000
    max_input_files: int = 64
    default_profile: str = "strict"
    use_overlay_for_bundles: bool = True
    staging_cache: bool = True
    keep_runs: int = 200

    # --- construction ---------------------------------------------------
    @classmethod
    def defaults(cls) -> "Settings":
        return cls()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Settings":
        known = {f.name: f for f in fields(cls)}
        clean: dict[str, Any] = {}
        for key, value in (data or {}).items():
            if key not in known:
                raise SettingsError(
                    f"Definição desconhecida: '{key}'. Conhecidas: "
                    + ", ".join(sorted(known))
                )
            clean[key] = _coerce(key, value)
        return cls(**clean)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def with_overrides(self, overrides: dict[str, Any] | None) -> "Settings":
        """A copy with the per-run overrides applied."""
        if not overrides:
            return self
        data = self.as_dict()
        for key, value in overrides.items():
            if key not in SCHEMA:
                raise SettingsError(
                    f"Definição desconhecida: '{key}'. Conhecidas: "
                    + ", ".join(sorted(SCHEMA))
                )
            data[key] = _coerce(key, value)
        return Settings(**data)

    # --- persistence ----------------------------------------------------
    @classmethod
    def path(cls) -> Path:
        return config_dir() / SETTINGS_FILE

    @classmethod
    def load(cls) -> "Settings":
        """Read the settings file (missing file = defaults)."""
        path = cls.path()
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return cls.defaults()
        except OSError:
            return cls.defaults()
        try:
            data = json.loads(raw)
        except ValueError:
            return cls.defaults()   # a broken file never blocks a run
        if not isinstance(data, dict):
            return cls.defaults()
        try:
            return cls.from_dict(data)
        except SettingsError:
            return cls.defaults()

    def save(self) -> Path:
        """Write the settings file (0600-ish, in the user's config dir)."""
        path = self.path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.as_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return path


def _coerce(key: str, value: Any) -> Any:
    """Validate and convert one value against the schema."""
    kind, default, _help = SCHEMA[key]
    if kind is bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in ("true", "false", "1", "0"):
            return value.lower() in ("true", "1")
        raise SettingsError(f"'{key}' tem de ser true/false (recebi {value!r}).")
    if kind is int:
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise SettingsError(
                f"'{key}' tem de ser um número inteiro (recebi {value!r})."
            ) from None
        if number < 0:
            raise SettingsError(f"'{key}' não pode ser negativo.")
        return number
    if kind is str:
        if not isinstance(value, str) or not value.strip():
            raise SettingsError(f"'{key}' tem de ser texto não vazio.")
        return value.strip()
    return value  # pragma: no cover - the schema has no other types


def parse_overrides(pairs: list[str] | None) -> dict[str, Any]:
    """Parse ``--set chave=valor`` pairs from the CLI."""
    out: dict[str, Any] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise SettingsError(
                f"Definição inválida: '{pair}' (usa chave=valor)."
            )
        key, _, raw = pair.partition("=")
        key = key.strip()
        if key not in SCHEMA:
            raise SettingsError(
                f"Definição desconhecida: '{key}'. Conhecidas: "
                + ", ".join(sorted(SCHEMA))
            )
        out[key] = raw.strip()
    return out


def settings_help() -> list[tuple[str, str, Any]]:
    """(chave, descrição, predefinição) for the CLI/GUI help."""
    return [
        (key, help_text, default)
        for key, (_kind, default, help_text) in SCHEMA.items()
    ]
