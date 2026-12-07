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
        platform="linux",
        bwrap=True,
        bwrap_works=True,
        cgroups_v2=True,
        seccomp=True,
        ram_total_mb=8000,
        ram_available_mb=4000,
        cpu_count=4,
    )
    monkeypatch.setattr(engine.probe, "get_capabilities", lambda refresh=False: caps)
    monkeypatch.setattr(
        engine,
        "select_backend",
        lambda caps, profile, allow_weak=False: fake,
    )
    monkeypatch.setattr(engine.config, "is_root", lambda: False)
    return fake, prog


def _target(tmp_path, prog, kind):
    if kind == "file":
        return prog
    root = tmp_path / "bundle"
    root.mkdir()
    (root / "run.sh").write_text("script")
    return root


def test_warm_pool_is_injected_only_for_qemu(fake_env, monkeypatch):
    _, prog = fake_env
    from pathlib import Path

    from sandboxlab.backends import qemu_vm

    pool = object()
    created = []

    class FakeQemu:
        name = "qemu-microvm"
        isolation_level = 0

        def __init__(self, warm_pool=None):
            if warm_pool is not None:
                created.append(warm_pool)

        def _require_ready(self, caps):
            return Path("/fake/image")

        def execute(self, req, caps, profile, report, settings):
            assert req.warm_pool is True
            report.result.exit_code = 0
            return report

    monkeypatch.setattr(qemu_vm, "QemuVmBackend", FakeQemu)
    monkeypatch.setattr(
        engine, "select_backend", lambda caps, profile, allow_weak=False: FakeQemu()
    )
    from sandboxlab.vm import warm_pool

    monkeypatch.setattr(warm_pool, "get_shared_pool", lambda image, caps, profile: pool)
    engine.run(RunRequest(binary=prog, warm_pool=True))
    assert created == [pool]


def test_warm_pool_is_rejected_for_non_qemu_backend(fake_env):
    fake, prog = fake_env
    with pytest.raises(IsolationUnavailableError, match="qemu-microvm"):
        engine.run(RunRequest(binary=prog, warm_pool=True))
    assert not fake.calls


def test_linux_rejects_windows_pe_before_backend(fake_env, tmp_path):
    import sys

    if not sys.platform.startswith("linux"):
        pytest.skip("a rejeição PE específica é do backend Linux")
    fake, _ = fake_env
    executable = tmp_path / "programa.exe"
    executable.write_bytes(b"MZ" + b"\0" * 20)
    with pytest.raises(InvalidRequestError, match="windows-sandbox"):
        engine.run(RunRequest(binary=executable))
    assert not fake.calls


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


@pytest.mark.parametrize("kind", ["file", "bundle"])
def test_validation_rejects_root(fake_env, monkeypatch, tmp_path, kind):
    _, prog = fake_env
    monkeypatch.setattr(engine.config, "is_root", lambda: True)
    target = _target(tmp_path, prog, kind)
    with pytest.raises(InvalidRequestError) as exc:
        engine.run(RunRequest(binary=target))
    assert "root" in exc.value.message


def test_validation_rejects_binary_symlink_before_resolve(fake_env, tmp_path):
    _, prog = fake_env
    link = tmp_path / "program-link"
    link.symlink_to(prog)

    with pytest.raises(InvalidRequestError, match="Ligações simbólicas"):
        engine.run(RunRequest(binary=link))


@pytest.mark.parametrize("kind", ["file", "bundle"])
def test_validation_rejects_missing_input_for_file_and_bundle(fake_env, tmp_path, kind):
    _, prog = fake_env
    target = _target(tmp_path, prog, kind)
    with pytest.raises(InvalidRequestError, match="Ficheiro de entrada"):
        engine.run(RunRequest(binary=target, input_files=[tmp_path / "missing-input"]))


@pytest.mark.parametrize("kind", ["file", "bundle"])
def test_validation_rejects_input_symlink_for_file_and_bundle(fake_env, tmp_path, kind):
    _, prog = fake_env
    target = _target(tmp_path, prog, kind)
    external = tmp_path / "external-input"
    external.write_text("secret")
    external.chmod(0o600)
    link = tmp_path / "input-link"
    link.symlink_to(external)

    with pytest.raises(InvalidRequestError, match="Ligações simbólicas"):
        engine.run(RunRequest(binary=target, input_files=[link]))
    assert external.stat().st_mode & 0o777 == 0o600


def test_validation_rejects_input_name_collisions(fake_env, tmp_path):
    _, prog = fake_env
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    first = first_dir / "same.dat"
    second = second_dir / "same.dat"
    first.write_text("first")
    second.write_text("second")

    with pytest.raises(InvalidRequestError, match="Nomes duplicados"):
        engine.run(RunRequest(binary=prog, input_files=[first, second]))


def test_validation_rejects_input_matching_program_name(fake_env, tmp_path):
    _, prog = fake_env
    collision = tmp_path / prog.name
    collision.write_text("replace executable")

    with pytest.raises(InvalidRequestError, match="Nomes duplicados"):
        engine.run(RunRequest(binary=prog, input_files=[collision]))


@pytest.mark.parametrize("kind", ["file", "bundle"])
@pytest.mark.parametrize(
    ("field", "value"),
    [("memory_mb", 8), ("cpu_percent", 0), ("cpu_percent", 401)],
)
def test_validation_rejects_limits_for_file_and_bundle(
    fake_env, tmp_path, kind, field, value
):
    _, prog = fake_env
    target = _target(tmp_path, prog, kind)
    with pytest.raises(InvalidRequestError):
        engine.run(RunRequest(binary=target, **{field: value}))


def test_run_refuses_when_backend_too_weak(fake_env, monkeypatch):
    _, prog = fake_env

    class WeakBackend(FakeBackend):
        name = "fraco"
        isolation_level = 4

    monkeypatch.setattr(
        engine,
        "select_backend",
        lambda caps, profile, allow_weak=False: WeakBackend(),
    )
    with pytest.raises(IsolationUnavailableError) as exc:
        engine.run(RunRequest(binary=prog))
    assert exc.value.exit_code == 3


def test_profile_timeout_applies(fake_env):
    fake, prog = fake_env
    report = engine.run(RunRequest(binary=prog))  # timeout_s=30 default
    _req_usado, profile = fake.calls[0]
    assert profile.timeout_s >= 1
    assert report.request.profile == "strict"


def test_adaptive_memory_is_clamped_after_defaults(fake_env):
    """A None default must not bypass a tighter MCP/API settings override."""
    fake, prog = fake_env

    engine.run(
        RunRequest(binary=prog, memory_mb=None),
        settings_overrides={"max_memory_mb": 512},
    )

    req_usado, _profile = fake.calls[0]
    assert req_usado.memory_mb == 512  # adaptive value would be 1000 MB


def test_output_cap_uses_effective_settings_without_weakening_profile(
    fake_env, monkeypatch
):
    fake, prog = fake_env
    profile_cap = engine.get_profile(
        "strict", allow_weak_isolation=False
    ).max_output_bytes

    engine.run(
        RunRequest(binary=prog),
        settings_overrides={"max_output_bytes": 123},
    )
    assert fake.calls[0][1].max_output_bytes == 123

    # Even already-effective settings with a higher ceiling cannot weaken
    # the profile. Inject them directly so this is independent of the
    # settings override validation policy.
    from sandboxlab.core.settings import Settings

    monkeypatch.setattr(
        Settings,
        "load",
        classmethod(lambda cls: Settings(max_output_bytes=profile_cap + 1000)),
    )
    engine.run(RunRequest(binary=prog))
    assert fake.calls[1][1].max_output_bytes == profile_cap
