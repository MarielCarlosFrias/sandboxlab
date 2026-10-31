"""Paths and local configuration, cross-platform (spec sections 8.2, 9, 13)."""

from __future__ import annotations

import os
from pathlib import Path

from platformdirs import user_config_dir, user_data_dir

APP_NAME = "sandboxlab"


def config_dir() -> Path:
    return Path(user_config_dir(APP_NAME))


def data_dir() -> Path:
    return Path(user_data_dir(APP_NAME))


def runs_dir() -> Path:
    d = data_dir() / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def user_profiles_dir() -> Path:
    return config_dir() / "profiles"


def probe_cache_path() -> Path:
    return data_dir() / "probe_cache.json"


def vm_dir() -> Path:
    return data_dir() / "vm"


def mcp_config_path() -> Path:
    return config_dir() / "mcp.json"


def is_root() -> bool:
    """True when running with euid 0 / elevated (refuse by default, spec 16)."""
    if os.name == "posix":
        return os.geteuid() == 0
    return False  # admin detection lives in the Windows probe
