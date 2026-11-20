"""Unit tests for the core models (spec section 17)."""

import pytest

from sandboxlab.core.models import (
    Capabilities,
    NetworkMode,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)


def test_run_request_defaults():
    req = RunRequest(binary="/bin/true")
    assert req.profile is None
    assert RunRequest(binary="/bin/true", profile="strict").profile == "strict"
    assert req.args == []
    assert req.detail == "normal"
    assert req.allow_weak_isolation is False


def test_run_request_timeout_bounds():
    with pytest.raises(ValueError):
        RunRequest(binary="/bin/true", timeout_s=0)
    with pytest.raises(ValueError):
        RunRequest(binary="/bin/true", timeout_s=99999)


def test_report_roundtrip_json():
    rep = Report(
        run_id="abc123",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/bin/true", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    data = rep.model_dump(mode="json")
    assert data["schema_version"] == "1.0"
    assert data["output"]["untrusted"] is True
    rep2 = Report(**data)
    assert rep2.run_id == "abc123"


def test_report_has_no_safe_field():
    rep = Report(
        run_id="x",
        started_at="t",
        request=ReportRequest(binary="b", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    assert "safe" not in rep.model_dump()
    assert rep.risk.level.value in ("low", "medium", "high")


def test_isolation_level_linux(tmp_path):
    caps = Capabilities(
        platform="linux",
        bwrap=True,
        bwrap_works=True,
        cgroups_v2=True,
        seccomp=True,
    )
    assert caps.isolation_level() == 1
    caps.cgroups_v2 = False
    assert caps.isolation_level() == 2
    caps.bwrap_works = False
    caps.podman = True
    assert caps.isolation_level() == 3
    caps.podman = False
    assert caps.isolation_level() == 4


def test_isolation_level_vm_and_windows():
    caps = Capabilities(platform="linux", kvm=True, vm_installed=True)
    assert caps.isolation_level() == 0
    caps = Capabilities(platform="win32", wsl2=True)
    assert caps.isolation_level() == 1
    caps = Capabilities(platform="win32", windows_sandbox=True)
    assert caps.isolation_level() == 2
    caps = Capabilities(platform="win32")
    assert caps.isolation_level() == 4
    caps = Capabilities(platform="win32", whpx=True, vm_installed=True)
    assert caps.isolation_level() == 0


def test_network_mode_values():
    assert {m.value for m in NetworkMode} == {"none", "loopback", "proxy-log", "allow"}
