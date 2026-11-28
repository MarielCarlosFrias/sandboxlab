"""Explicit Windows Sandbox profile and backend routing tests."""

import pytest

from sandboxlab import backends
from sandboxlab.core.engine import _apply_adaptive_limits
from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.core.models import Capabilities, RunRequest
from sandboxlab.profiles.loader import get_profile


class _Candidate:
    def __init__(self, name, level):
        self.name = name
        self.isolation_level = level


def test_windows_profile_has_explicit_backend_and_supported_limits():
    profile = get_profile("windows-sandbox")
    assert profile.backend == "windows-sandbox"
    assert profile.min_isolation_level == 2
    assert profile.network.value == "none"
    assert profile.cpu_percent is None
    assert profile.max_processes == 128


def test_windows_profile_does_not_select_wsl_or_linux_vm(monkeypatch):
    profile = get_profile("windows-sandbox")
    candidates = [
        _Candidate("qemu-microvm", 0),
        _Candidate("wsl2-bwrap", 1),
        _Candidate("windows-sandbox", 2),
        _Candidate("job-objects", 4),
    ]
    monkeypatch.setattr(backends, "_available_backends", lambda caps: candidates)
    selected = backends.select_backend(
        Capabilities(platform="win32", windows_sandbox=True), profile
    )
    assert selected.name == "windows-sandbox"


def test_explicit_backend_unavailable_fails_closed(monkeypatch):
    profile = get_profile("windows-sandbox")
    monkeypatch.setattr(
        backends,
        "_available_backends",
        lambda caps: [_Candidate("qemu-microvm", 0), _Candidate("wsl2-bwrap", 1)],
    )
    with pytest.raises(IsolationUnavailableError, match="windows-sandbox"):
        backends.select_backend(Capabilities(platform="win32"), profile)


def test_adaptive_defaults_keep_windows_sandbox_options_supported(tmp_path):
    profile = get_profile("windows-sandbox")
    executable = tmp_path / "prog.exe"
    executable.write_bytes(b"MZ" + b"\0" * 20)
    req = RunRequest(binary=executable)
    req = _apply_adaptive_limits(req, Capabilities(), profile)
    assert req.cpu_percent is None
    assert req.max_processes is None

    from sandboxlab.backends.windows_sandbox import _validate_options
    from sandboxlab.core.errors import InvalidRequestError

    _validate_options(req, profile)
    with pytest.raises(InvalidRequestError, match="cpu_percent"):
        _validate_options(req.model_copy(update={"cpu_percent": 50}), profile)
    with pytest.raises(InvalidRequestError, match="max_processes"):
        _validate_options(req.model_copy(update={"max_processes": 1}), profile)
