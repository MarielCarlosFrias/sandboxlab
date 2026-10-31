"""Unit tests for the core engine using a fake backend (no bwrap needed)."""

import pytest

from sandboxlab.core import engine
from sandboxlab.core.errors import (
    InvalidRequestError,
    IsolationUnavailableError,
)
from sandboxlab.core.models import Capabilities, Report, RunRequest


class FakeBackend:
    """Records the request and returns the report untouched."""

    name = "fake"
    isolation_level = 1

    def __init__(self):
        self.calls = []

    def execute(self, req, caps, profile, report: Report) -> Report:
        self.calls.append((req, profile))
        report.result.exit_code = 0
        return report


@pytest.fixture
def fake_env(tmp_path, monkeypatch):
    """Engine with a functional fake probe + fake backend registry."""
    fake = FakeBackend()
    prog = tmp_path / "programa.py"
    prog.write_text("print('x')")

    caps = Capabilities(
        platform="linux", bwrap=True, bwrap_works=True, cgroups_v2=True,
        seccomp=True, ram_total_mb=8000, ram_available_mb=4000, cpu_count=4,
    )
    monkeypatch.setattr(engine.probe, "get_capabilities", lambda refresh=False: caps)
    monkeypatch.setattr(
        engine, "select_backend",
        lambda caps, profile, allow_weak=False: fake,
    )
    monkeypatch.setattr(engine.config, "is_root", lambda: False)
    return fake, prog


def test_run_uses_single_entry_point(fake_env):
    fake, prog = fake_env
    req = RunRequest(binary=prog)
    report = engine.run(req)
    assert report.result.exit_code == 0
    assert report.isolation.backend == "fake"
    assert len(fake.calls) == 1
    # adaptive limits were applied (25% of available RAM)
    req_usado, profile = fake.calls[0]
    assert req_usado.memory_mb == pytest.approx(1000, rel=0.05)
    assert req_usado.cpu_percent == 50
    assert profile.name == "strict"


def test_validation_rejects_missing_binary(fake_env, tmp_path, monkeypatch):
    with pytest.raises(InvalidRequestError) as exc:
        engine.run(RunRequest(binary=tmp_path / "nao-existe"))
    assert exc.value.exit_code == 2


def test_validation_rejects_dotdot(fake_env):
    with pytest.raises(InvalidRequestError):
        engine.run(RunRequest(binary="../fora"))


def test_validation_rejects_root(fake_env, monkeypatch):
    _, prog = fake_env
    monkeypatch.setattr(engine.config, "is_root", lambda: True)
    with pytest.raises(InvalidRequestError) as exc:
        engine.run(RunRequest(binary=prog))
    assert "root" in exc.value.message


def test_run_refuses_when_backend_too_weak(fake_env, monkeypatch):
    _, prog = fake_env

    class WeakBackend(FakeBackend):
        name = "fraco"
        isolation_level = 4

    monkeypatch.setattr(
        engine, "select_backend",
        lambda caps, profile, allow_weak=False: WeakBackend(),
    )
    with pytest.raises(IsolationUnavailableError) as exc:
        engine.run(RunRequest(binary=prog))
    assert exc.value.exit_code == 3


def test_profile_timeout_applies(fake_env):
    fake, prog = fake_env
    report = engine.run(RunRequest(binary=prog))  # timeout_s=30 default
    req_usado, profile = fake.calls[0]
    assert profile.timeout_s >= 1
    assert report.request.profile == "strict"
