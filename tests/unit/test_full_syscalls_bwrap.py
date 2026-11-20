"""Full-detail strace selection and explicit light-mode degradation."""

import pytest

from sandboxlab.backends.base import RunContext
from sandboxlab.backends.bwrap import build_argv
from sandboxlab.core.models import Capabilities, NetworkMode, Profile, RunRequest


def _context(tmp_path):
    sandbox = tmp_path / "input"
    work = tmp_path / "work"
    sandbox.mkdir(exist_ok=True)
    work.mkdir(exist_ok=True)
    ctx = RunContext(
        run_id="full-trace",
        workdir=tmp_path,
        sandbox_dir=sandbox,
        writable_dir=work,
        extra={"program_argv": ["/sandbox/prog"]},
    )
    return ctx


def _request(tmp_path, **changes):
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF-test")
    return RunRequest(binary=binary, detail="full", **changes)


@pytest.mark.parametrize("network", [NetworkMode.NONE, NetworkMode.ALLOW])
def test_detail_full_selects_all_syscalls_without_profile_monitor(
    tmp_path, monkeypatch, network
):
    monkeypatch.setattr("sandboxlab.backends.bwrap.strace_available", lambda: True)
    argv, notes = build_argv(
        _request(tmp_path, network=network),
        _context(tmp_path),
        Profile(name="strict", network=network, monitor_syscalls=False),
        Capabilities(platform="linux", systemd_run_user=True),
        9,
    )

    assert "strace" in argv
    assert "-f" in argv
    assert argv[argv.index("-e") + 1] == "trace=%all"
    assert not any("degradado" in note for note in notes)


def test_detail_full_light_degrades_instead_of_tracing(tmp_path, monkeypatch):
    monkeypatch.setattr("sandboxlab.backends.bwrap.strace_available", lambda: True)
    argv, notes = build_argv(
        _request(tmp_path, light=True),
        _context(tmp_path),
        Profile(name="paranoico", monitor_syscalls=True),
        Capabilities(platform="linux", systemd_run_user=True),
        9,
    )

    assert "strace" not in argv
    assert any("detail=full degradado por light=true" in note for note in notes)


def test_detail_full_without_strace_is_an_honest_degradation(tmp_path, monkeypatch):
    monkeypatch.setattr("sandboxlab.backends.bwrap.strace_available", lambda: False)
    argv, notes = build_argv(
        _request(tmp_path, network=NetworkMode.ALLOW),
        _context(tmp_path),
        Profile(name="lenient", network=NetworkMode.ALLOW),
        Capabilities(platform="linux", systemd_run_user=True),
        9,
    )

    assert "strace" not in argv
    assert any("detail=full degradado" in note for note in notes)
    assert any("rede ALLOW permaneceu ativa" in note for note in notes)
