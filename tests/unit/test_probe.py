"""Unit tests for the capability probe and its cache (spec section 7)."""

import json

import pytest

from sandboxlab import probe as probe_mod
from sandboxlab.core.models import Capabilities


def test_fingerprint_works_without_posix_os_calls(monkeypatch):
    """Windows has no os.uname/getuid; the cache fingerprint must still work."""
    monkeypatch.delattr(probe_mod.os, "uname", raising=False)
    monkeypatch.delattr(probe_mod.os, "getuid", raising=False)
    monkeypatch.delattr(probe_mod.os, "geteuid", raising=False)
    value = probe_mod._fingerprint()
    assert isinstance(value, str) and value


def test_cache_roundtrip(tmp_path, monkeypatch):
    cache = tmp_path / "probe_cache.json"
    monkeypatch.setattr(probe_mod, "probe_cache_path", lambda: cache)

    called = {"n": 0}

    class FakeProbe:
        def __call__(self):
            called["n"] += 1
            return Capabilities(platform="linux", bwrap=True, bwrap_works=True)

    monkeypatch.setitem(
        __import__("sys").modules,
        "sandboxlab.probe.linux",
        type("M", (), {"probe": FakeProbe()})(),
    )
    monkeypatch.setattr(__import__("sys"), "platform", "linux")

    caps1 = probe_mod.get_capabilities(refresh=True)
    assert caps1.bwrap_works is True
    assert cache.is_file()

    caps2 = probe_mod.get_capabilities()  # from cache
    assert called["n"] == 1
    assert caps2.bwrap_works is True


def test_cache_invalidated_by_version(tmp_path, monkeypatch):
    cache = tmp_path / "probe_cache.json"
    cache.write_text(
        json.dumps(
            {
                "probe_version": -999,
                "platform": "linux",
                "capabilities": Capabilities(platform="linux").model_dump(mode="json"),
            }
        )
    )
    monkeypatch.setattr(probe_mod, "probe_cache_path", lambda: cache)

    import sys

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setitem(
        sys.modules,
        "sandboxlab.probe.linux",
        type(
            "M",
            (),
            {"probe": staticmethod(lambda: Capabilities(platform="linux", kvm=True))},
        )(),
    )
    caps = probe_mod.get_capabilities()
    assert caps.kvm is True  # re-probed because version did not match


def test_corrupt_cache_recovers(tmp_path, monkeypatch):
    cache = tmp_path / "probe_cache.json"
    cache.write_text("isto não é json", encoding="utf-8")
    monkeypatch.setattr(probe_mod, "probe_cache_path", lambda: cache)

    import sys

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setitem(
        sys.modules,
        "sandboxlab.probe.linux",
        type(
            "M", (), {"probe": staticmethod(lambda: Capabilities(platform="linux"))}
        )(),
    )
    caps = probe_mod.get_capabilities()
    assert isinstance(caps, Capabilities)


@pytest.mark.skipif(__import__("sys").platform != "linux", reason="só em Linux")
def test_real_linux_probe_runs():
    caps = probe_mod.get_capabilities(refresh=True)
    assert caps.cpu_count >= 1
    assert caps.ram_total_mb > 0
    assert caps.isolation_level() is not None
