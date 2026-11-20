"""Unit tests for the full argv layering (spec §8.3.2).

Regression tests for the real bug found on Linux: --json-status-fd applied
AFTER the systemd-run wrapper leaked --user/--scope into bwrap's options.
"""

from pathlib import Path

import pytest

from sandboxlab.backends.base import RunContext
from sandboxlab.backends.bwrap import build_argv
from sandboxlab.core.models import Capabilities, Profile, RunRequest


def _ctx(tmp_path) -> RunContext:
    sandbox = tmp_path / "input"
    work = tmp_path / "work"
    sandbox.mkdir()
    work.mkdir()
    ctx = RunContext(
        run_id="t1", workdir=tmp_path, sandbox_dir=sandbox, writable_dir=work
    )
    ctx.extra["program_argv"] = ["/sandbox/prog", "arg1"]
    return ctx


def _req(tmp_path) -> RunRequest:
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF-fake")
    return RunRequest(
        binary=binary,
        args=["arg1"],
        network=None,
        memory_mb=256,
        cpu_percent=50,
        max_processes=32,
        timeout_s=30,
    )


CGROUP_FLAGS = ("--user", "--scope", "--quiet", "--collect")


def _assert_no_cgroup_flags_after_bwrap(argv: list[str]) -> None:
    b = argv.index("bwrap")
    for part in argv[b:]:
        assert part not in CGROUP_FLAGS, f"'{part}' não pode aparecer depois de bwrap"
        assert not part.startswith("-p"), f"propriedade cgroup '{part}' mal posicionada"


def test_all_layers_with_wrapper(tmp_path, monkeypatch):
    import sandboxlab.backends.bwrap as bw

    monkeypatch.setattr(bw, "strace_available", lambda: True)
    caps = Capabilities(platform="linux", systemd_run_user=True)
    argv, notes = build_argv(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), caps, 99
    )

    # Layer 1: systemd-run outermost, ending with '--' before strace.
    assert argv[0] == "systemd-run"
    assert set(CGROUP_FLAGS) <= set(argv)  # flags existem, mas...
    _assert_no_cgroup_flags_after_bwrap(argv)  # ...só ANTES do bwrap
    sep = argv.index("--")
    assert argv[sep + 1] == "strace"  # Layer 2: strace fora do sandbox
    strace_sep = argv.index("--", sep + 1)
    assert argv[strace_sep + 1] == "bwrap"  # Layer 3: bwrap
    assert notes == []


def test_json_status_fd_is_bwrap_option_not_wrappers(tmp_path):
    caps = Capabilities(platform="linux", systemd_run_user=True)
    argv, _ = build_argv(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), caps, 42
    )
    b = argv.index("bwrap")
    assert argv[b + 1 : b + 3] == ["--json-status-fd", "42"]
    _assert_no_cgroup_flags_after_bwrap(argv)


def test_strace_log_lives_on_host_not_in_work(tmp_path, monkeypatch):
    import sandboxlab.backends.bwrap as bw

    monkeypatch.setattr(bw, "strace_available", lambda: True)
    caps = Capabilities(platform="linux", systemd_run_user=True)
    argv, _ = build_argv(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), caps, 1
    )
    o = argv.index("-o")
    log = Path(argv[o + 1])
    assert log.parent == tmp_path  # host workdir (§8.3.6)
    assert "/work" not in str(log)  # nunca dentro do sandbox


def test_no_wrapper_layers(tmp_path, monkeypatch):
    import sandboxlab.backends.bwrap as bw

    monkeypatch.setattr(bw, "strace_available", lambda: False)
    caps = Capabilities(platform="linux", systemd_run_user=False)
    argv, notes = build_argv(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), caps, 7
    )

    assert argv[0] == "bwrap"  # sem systemd-run, sem strace
    assert argv[1:3] == ["--json-status-fd", "7"]
    assert "strace" not in argv
    assert any("strace" in n for n in notes)
    assert any("systemd-run" in n for n in notes)


def test_strace_only_when_network_disabled(tmp_path):
    from sandboxlab.core.models import NetworkMode

    caps = Capabilities(platform="linux", systemd_run_user=False)
    req = _req(tmp_path).model_copy(update={"network": NetworkMode.ALLOW})
    argv, _ = build_argv(
        req,
        _ctx(tmp_path),
        Profile(name="lenient", network=NetworkMode.ALLOW),
        caps,
        3,
    )
    assert "strace" not in argv
    assert "--unshare-net" not in argv


# --- §8.3.4 / §8.4.5 / §8.4.6: _run_isolated sem bwrap real ----------------


class _FakeProc:
    """A Popen that fails to prepare the sandbox (no child-pid)."""

    pid = 999999

    def __init__(self, *args, **kwargs):
        self.returncode = 1
        # D40: the output goes to the run's log files.
        for stream, data in (
            ("stdout", b""),
            ("stderr", b"bwrap: Can't mkdir /sandbox: Read-only file system"),
        ):
            handle = kwargs.get(stream)
            if handle is not None:
                handle.write(data)
                handle.flush()

    def wait(self, timeout=None):
        return 1

    def communicate(self, timeout=None):
        return b"", b"bwrap: Can't mkdir /sandbox: Read-only file system"

    def kill(self):
        pass


def test_setup_failure_exit4_with_argv(tmp_path, monkeypatch):
    """No child-pid in status fd → InternalError (exit 4) with argv, never a
    normal report (spec §8.3.4, §8.4.6)."""

    import sandboxlab.backends.bwrap as bw

    monkeypatch.setattr(bw.subprocess, "Popen", _FakeProc)
    monkeypatch.setattr("time.sleep", lambda s: None)  # speed up kill tree

    from sandboxlab.core.errors import InternalError

    backend = bw.BwrapBackend()
    req = _req(tmp_path)
    caps = Capabilities(platform="linux", systemd_run_user=True)
    with pytest.raises(InternalError) as excinfo:
        backend._run_isolated(req, _ctx(tmp_path), Profile(name="strict"), caps)
    assert excinfo.value.exit_code == 4
    assert "argv" in excinfo.value.message
    assert "systemd-run" in excinfo.value.message  # argv completo
    assert "bwrap" in excinfo.value.message


def test_normal_path_reports_child_exit(tmp_path, monkeypatch):
    """Happy path with simulated Popen: status {'child-pid':1, 'exit-code':0}."""
    import json
    import os

    import sandboxlab.backends.bwrap as bw

    real_pipe = os.pipe

    def fake_pipe():
        # keep a copy of the payload in the read end before EOF
        r, w = real_pipe()
        os.write(
            w,
            (
                json.dumps({"child-pid": 1})
                + "\n"
                + json.dumps({"exit-code": 0})
                + "\n"
            ).encode(),
        )
        os.close(w)
        return r, w

    class FakeProc2:
        pid = 999998

        def __init__(self, *args, **kwargs):
            self.returncode = 0
            # D40: the output goes to the run's log files.
            for stream, data in (("stdout", b"feito"), ("stderr", b"")):
                handle = kwargs.get(stream)
                if handle is not None:
                    handle.write(data)
                    handle.flush()

        def wait(self, timeout=None):
            return 0

        def communicate(self, timeout=None):
            return b"feito", b""

        def kill(self):
            pass

    monkeypatch.setattr(bw.os, "pipe", fake_pipe)
    monkeypatch.setattr(bw.subprocess, "Popen", FakeProc2)
    monkeypatch.setattr("time.sleep", lambda s: None)

    from sandboxlab.backends.base import RawResult

    backend = bw.BwrapBackend()
    raw = backend._run_isolated(
        _req(tmp_path),
        _ctx(tmp_path),
        Profile(name="strict"),
        Capabilities(platform="linux", systemd_run_user=False),
    )
    assert isinstance(raw, RawResult)
    assert raw.exit_code == 0 and raw.signal is None
    assert raw.stdout == b"feito"
