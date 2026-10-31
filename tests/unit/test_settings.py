"""Unit tests: the settings (limits the user or an AI agent can change)."""

import json

import pytest

from sandboxlab.core.settings import (
    SCHEMA,
    Settings,
    SettingsError,
    parse_overrides,
    settings_help,
)


def test_defaults_are_used_when_there_is_no_file(tmp_path, monkeypatch):
    monkeypatch.setattr(Settings, "path", classmethod(lambda cls: tmp_path / "s.json"))
    s = Settings.load()
    assert s.max_bundle_bytes == SCHEMA["max_bundle_bytes"][1]
    assert s.default_profile == "strict"


def test_settings_roundtrip_through_the_file(tmp_path, monkeypatch):
    monkeypatch.setattr(Settings, "path", classmethod(lambda cls: tmp_path / "s.json"))
    s = Settings.load().with_overrides({"max_bundle_bytes": 4 * 1024**3})
    s.save()
    again = Settings.load()
    assert again.max_bundle_bytes == 4 * 1024**3
    data = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert data["max_bundle_bytes"] == 4 * 1024**3


def test_unknown_key_is_refused():
    with pytest.raises(SettingsError) as excinfo:
        Settings().with_overrides({"max_bundels_bytes": 1})
    assert "desconhecida" in str(excinfo.value)


def test_wrong_type_is_refused():
    with pytest.raises(SettingsError):
        Settings().with_overrides({"max_timeout_s": "muito"})
    with pytest.raises(SettingsError):
        Settings().with_overrides({"use_overlay_for_bundles": "talvez"})


def test_negative_values_are_refused():
    with pytest.raises(SettingsError):
        Settings().with_overrides({"max_timeout_s": -1})


def test_bool_accepts_strings_from_the_cli():
    s = Settings().with_overrides({"use_overlay_for_bundles": "false"})
    assert s.use_overlay_for_bundles is False
    s2 = Settings().with_overrides({"use_overlay_for_bundles": "true"})
    assert s2.use_overlay_for_bundles is True


def test_parse_overrides_from_the_cli():
    out = parse_overrides(["max_timeout_s=120", "default_profile=paranoico"])
    assert out == {"max_timeout_s": "120", "default_profile": "paranoico"}
    with pytest.raises(SettingsError):
        parse_overrides(["sem_igual"])
    with pytest.raises(SettingsError):
        parse_overrides(["chave_desconhecida=1"])


def test_settings_help_lists_every_key():
    keys = {key for key, _desc, _default in settings_help()}
    assert keys == set(SCHEMA)


def test_engine_applies_the_settings(tmp_path, monkeypatch):
    """A per-run override really limits the run (fail closed)."""
    from sandboxlab.core import engine
    from sandboxlab.core.models import RunRequest
    from sandboxlab.core.errors import InvalidRequestError

    monkeypatch.setattr(Settings, "path", classmethod(lambda cls: tmp_path / "s.json"))
    seen = {}

    class FakeBackend:
        name = "fake"
        isolation_level = 1

        def execute(self, req, caps, profile, report, settings=None):
            seen["timeout"] = req.timeout_s
            seen["settings"] = settings
            report.result.exit_code = 0
            return report

    from sandboxlab.core.models import Capabilities

    monkeypatch.setattr(engine.probe, "get_capabilities",
                        lambda refresh=False: Capabilities(
                            platform="linux", bwrap=True, bwrap_works=True
                        ))
    monkeypatch.setattr(engine, "select_backend",
                        lambda caps, profile, allow_weak=False: FakeBackend())
    monkeypatch.setattr(engine.config, "is_root", lambda: False)

    prog = tmp_path / "p.py"
    prog.write_text("print('x')")
    engine.run(RunRequest(binary=prog, timeout_s=600),
               settings_overrides={"max_timeout_s": 60})
    assert seen["timeout"] == 60
    assert seen["settings"].max_timeout_s == 60


def test_too_many_input_files_is_refused(tmp_path, monkeypatch):
    from sandboxlab.core import engine
    from sandboxlab.core.errors import InvalidRequestError
    from sandboxlab.core.models import RunRequest

    monkeypatch.setattr(Settings, "path", classmethod(lambda cls: tmp_path / "s.json"))
    monkeypatch.setattr(engine.config, "is_root", lambda: False)
    prog = tmp_path / "p.py"
    prog.write_text("print('x')")
    inputs = []
    for i in range(3):
        f = tmp_path / f"in{i}.txt"
        f.write_text("x")
        inputs.append(f)
    with pytest.raises(InvalidRequestError):
        engine.run(
            RunRequest(binary=prog, input_files=inputs),
            settings_overrides={"max_input_files": 2},
        )
