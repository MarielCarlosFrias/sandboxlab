"""Unit tests for profile loading (spec section 9)."""

import pytest

from sandboxlab.core.errors import InvalidRequestError
from sandboxlab.profiles.loader import get_profile, load_profiles


def test_builtin_profiles_present():
    profiles = load_profiles()
    for name in ("strict", "paranoico", "build", "lenient", "vm-paranoico"):
        assert name in profiles, f"perfil {name} em falta"
        assert profiles[name].builtin


def test_strict_is_default_and_restrictive():
    p = get_profile("strict")
    assert p.min_isolation_level == 1
    assert p.network.value == "none"
    assert p.timeout_s > 0


def test_vm_paranoico_requires_level_zero():
    p = get_profile("vm-paranoico")
    assert p.min_isolation_level == 0


def test_unknown_profile_raises():
    with pytest.raises(InvalidRequestError):
        get_profile("nao-existe")


def test_profile_fields_validated():
    profiles = load_profiles()
    for p in profiles.values():
        assert 0 <= p.min_isolation_level <= 4
        assert p.max_processes >= 1
        assert p.max_output_bytes > 0


def test_custom_weak_profile_blocked(tmp_path, monkeypatch):
    from sandboxlab.profiles import loader

    (tmp_path / "fraco.toml").write_text(
        'name = "fraco"\nmin_isolation_level = 4\n', encoding="utf-8"
    )
    monkeypatch.setattr(loader, "user_profiles_dir", lambda: tmp_path)
    with pytest.raises(InvalidRequestError):
        get_profile("fraco")
    p = get_profile("fraco", allow_weak_isolation=True)
    assert p.min_isolation_level == 4
    assert not p.builtin
