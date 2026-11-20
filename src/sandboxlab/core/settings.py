"""User and agent settings — multiplatform, one JSON file.

The limits of the SandboxLab are not hardcoded: they live in
``<config_dir>/settings.json`` (platformdirs → ``~/.config/sandboxlab``
on Linux, ``%APPDATA%\\sandboxlab`` on Windows). A developer edits the
file; an AI agent edits it through the MCP tool or the REST API; the CLI
overrides it for a single run with ``--set chave=valor``.

Unknown keys are REFUSED (exit 2): a typo must never silently keep the
old limit. A present but unreadable/invalid file is an error, never an
implicit request to return to potentially wider defaults.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from ..core.config import config_dir

SETTINGS_FILE = "settings.json"

#: name -> (type, default, help)
SCHEMA: dict[str, tuple[type, Any, str]] = {
    "max_bundle_bytes": (
        int,
        512 * 1024 * 1024,
        "Tamanho máximo (bytes) de um programa em pasta (bundle).",
    ),
    "max_bundle_files": (
        int,
        20_000,
        "Número máximo de ficheiros num bundle.",
    ),
    "max_timeout_s": (
        int,
        3600,
        "Timeout máximo de uma execução (segundos).",
    ),
    "max_memory_mb": (
        int,
        16 * 1024,
        "Memória máxima que um programa pode pedir (MB).",
    ),
    "max_output_bytes": (
        int,
        1_000_000,
        "Máximo de stdout/stderr guardado (bytes).",
    ),
    "max_input_files": (
        int,
        64,
        "Número máximo de ficheiros de entrada por execução.",
    ),
    "default_profile": (
        str,
        "strict",
        "Perfil usado quando o pedido não indica outro.",
    ),
    "use_overlay_for_bundles": (
        bool,
        True,
        "Usar overlayfs para as pastas (sem cópia, sem limite de tamanho).",
    ),
    "staging_cache": (
        bool,
        True,
        "Usar a cache de staging (hardlinks) para ficheiros.",
    ),
    "keep_runs": (
        int,
        200,
        "Quantos relatórios manter no histórico.",
    ),
}

# Inclusive bounds for numeric fields. Zero is meaningful for file-count
# ceilings (it disables that kind of input); time, memory and storage need a
# positive minimum. Upper bounds reject corrupted/absurd JSON instead of
# passing effectively unlimited values to backends.
RANGES: dict[str, tuple[int, int]] = {
    "max_bundle_bytes": (1, 64 * 1024**3),
    "max_bundle_files": (0, 1_000_000),
    "max_timeout_s": (1, 3600),
    "max_memory_mb": (16, 1024 * 1024),
    "max_output_bytes": (1, 100 * 1024**2),
    "max_input_files": (0, 10_000),
    "keep_runs": (1, 100_000),
}

# These are the persisted execution ceilings that a per-run override may
# tighten but never raise. Other settings (profile/cache/retention) are not
# resource ceilings and retain their normal override semantics.
PERSISTED_CEILINGS = frozenset(
    {
        "max_bundle_bytes",
        "max_bundle_files",
        "max_timeout_s",
        "max_memory_mb",
        "max_output_bytes",
        "max_input_files",
    }
)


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
    def defaults(cls) -> Settings:
        return cls()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Settings:
        if not isinstance(data, dict):
            raise SettingsError("As definições têm de ser um objeto JSON.")
        known = {f.name: f for f in fields(cls)}
        clean: dict[str, Any] = {}
        for key, value in data.items():
            if key not in known:
                raise SettingsError(
                    f"Definição desconhecida: '{key}'. Conhecidas: "
                    + ", ".join(sorted(known))
                )
            clean[key] = _coerce(key, value)
        return cls(**clean)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def with_changes(self, changes: dict[str, Any] | None) -> Settings:
        """Return a copy with validated *persistent* changes applied."""
        if not changes:
            return self
        data = self.as_dict()
        data.update(changes)
        return type(self).from_dict(data)

    def with_overrides(self, overrides: dict[str, Any] | None) -> Settings:
        """Return a copy with per-run overrides applied.

        Resource ceilings can only stay equal or become stricter than the
        persisted values. Raising one is an explicit error rather than a
        silent clamp, so a caller never believes it received a higher limit.
        Use :meth:`with_changes` for deliberate persistent configuration
        edits (CLI/API/MCP settings commands).
        """
        if not overrides:
            return self
        candidate = self.with_changes(overrides)
        for key in PERSISTED_CEILINGS:
            requested = getattr(candidate, key)
            persisted = getattr(self, key)
            if requested > persisted:
                raise SettingsError(
                    f"Override por execução de '{key}' não pode aumentar o "
                    f"teto persistido ({requested} > {persisted})."
                )
        return candidate

    # --- persistence ----------------------------------------------------
    @classmethod
    def path(cls) -> Path:
        return config_dir() / SETTINGS_FILE

    @classmethod
    def load(cls) -> Settings:
        """Read settings; only a genuinely absent file selects defaults."""
        path = cls.path()
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return cls.defaults()
        except (OSError, UnicodeError) as exc:
            raise SettingsError(
                f"Não consegui ler as definições em {path}: {exc}"
            ) from exc
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise SettingsError(
                f"JSON inválido nas definições em {path}: {exc}"
            ) from exc
        try:
            return cls.from_dict(data)
        except SettingsError as exc:
            raise SettingsError(f"Definições inválidas em {path}: {exc}") from exc

    def save(self) -> Path:
        """Validate and atomically write settings with a private file mode."""
        # Direct dataclass construction bypasses from_dict; never let that
        # bypass validation on the persistence boundary.
        validated = type(self).from_dict(self.as_dict())
        path = self.path()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(validated.as_dict(), ensure_ascii=False, indent=2) + "\n"
        fd, temp_name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            temp_path.chmod(0o600)
            os.replace(temp_path, path)
        finally:
            # After os.replace the temporary name no longer exists.
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
        return path


def _coerce(key: str, value: Any) -> Any:
    """Validate and convert one value against the schema and its range."""
    kind, _default, _help = SCHEMA[key]
    if kind is bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in ("true", "false", "1", "0"):
            return value.lower() in ("true", "1")
        raise SettingsError(f"'{key}' tem de ser true/false (recebi {value!r}).")
    if kind is int:
        # bool is an int subclass; accepting it turns malformed JSON into a
        # numeric policy. Floats are likewise refused instead of truncated.
        if isinstance(value, bool):
            raise SettingsError(
                f"'{key}' tem de ser um número inteiro (recebi {value!r})."
            )
        if isinstance(value, int):
            number = value
        elif isinstance(value, str):
            try:
                number = int(value.strip(), 10)
            except ValueError:
                raise SettingsError(
                    f"'{key}' tem de ser um número inteiro (recebi {value!r})."
                ) from None
        else:
            raise SettingsError(
                f"'{key}' tem de ser um número inteiro (recebi {value!r})."
            )
        minimum, maximum = RANGES[key]
        if not minimum <= number <= maximum:
            raise SettingsError(
                f"'{key}' tem de estar entre {minimum} e {maximum} (recebi {number})."
            )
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
            raise SettingsError(f"Definição inválida: '{pair}' (usa chave=valor).")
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
        (key, help_text, default) for key, (_kind, default, help_text) in SCHEMA.items()
    ]
