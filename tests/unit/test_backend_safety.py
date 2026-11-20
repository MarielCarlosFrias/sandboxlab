"""Regression tests for scoped backend process/network safety."""

from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest

from sandboxlab.backends.base import RawResult, RunContext
from sandboxlab.core.models import (
    Capabilities,
    NetworkMode,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)


def _report(run_id: str = "backendsafety") -> Report:
    return Report(
        run_id=run_id,
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="prog", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="test"),
    )


def _ctx(tmp_path: Path, run_id: str = "backendsafety") -> RunContext:
    sandbox = tmp_path / run_id / "input"
    work = tmp_path / run_id / "work"
    sandbox.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(
        run_id=run_id,
        workdir=tmp_path / run_id,
        sandbox_dir=sandbox,
        writable_dir=work,
    )
    ctx.extra["program_argv"] = ["/sandbox/prog"]
    return ctx


def _req(tmp_path: Path, **changes) -> RunRequest:
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF-fake")
    values = {"binary": binary}
    values.update(changes)
    return RunRequest(**values)


def test_raw_result_truncation_flags_default_false():
    raw = RawResult(
        exit_code=0,
        signal=None,
        timed_out=False,
        stdout=b"",
        stderr=b"",
        wall_time_ms=0,
    )
    assert raw.stdout_truncated is False
    assert raw.stderr_truncated is False


@pytest.mark.parametrize("mode", [NetworkMode.LOOPBACK, NetworkMode.PROXY_LOG])
def test_bwrap_rejects_unimplemented_network_modes(tmp_path, mode):
    from sandboxlab.backends.bwrap import build_bwrap_command
    from sandboxlab.core.errors import InvalidRequestError

    with pytest.raises(InvalidRequestError, match="não está implementado"):
        build_bwrap_command(
            _req(tmp_path, network=mode),
            _ctx(tmp_path),
            Profile(name="custom", network=mode),
            None,
        )


def test_bwrap_allow_explicitly_shares_host_network(tmp_path):
    from sandboxlab.backends.bwrap import build_bwrap_command

    cmd = build_bwrap_command(
        _req(tmp_path, network=NetworkMode.ALLOW),
        _ctx(tmp_path),
        Profile(name="lenient", network=NetworkMode.ALLOW),
        None,
    )
    assert "--unshare-all" in cmd
    assert "--share-net" in cmd
    assert "--unshare-net" not in cmd


@pytest.mark.needs_bwrap
def test_bwrap_none_and_allow_controlled_interface_visibility(tmp_path):
    """No external traffic: inspect only /proc/net/dev in each namespace."""
    from sandboxlab.backends.bwrap import build_bwrap_command

    def interfaces(mode: NetworkMode) -> set[str]:
        ctx = _ctx(tmp_path, f"net-{mode.value}")
        ctx.extra["program_argv"] = ["/bin/cat", "/proc/net/dev"]
        cmd = build_bwrap_command(
            _req(tmp_path, network=mode),
            ctx,
            Profile(name="custom", network=mode),
            None,
        )
        completed = subprocess.run(cmd, capture_output=True, timeout=15, check=False)
        if (
            completed.returncode != 0
            and b"max_user_namespaces: Permission denied" in completed.stderr
        ):
            pytest.skip("o ambiente não permite --disable-userns neste bwrap")
        assert completed.returncode == 0, completed.stderr.decode(
            "utf-8", errors="replace"
        )
        return {
            line.split(":", 1)[0].strip()
            for line in completed.stdout.decode().splitlines()
            if ":" in line
        }

    host = interfaces(NetworkMode.ALLOW)
    isolated = interfaces(NetworkMode.NONE)
    assert isolated <= {"lo"}
    # On a host with non-loopback interfaces ALLOW must really share them;
    # a loopback-only host still validates the command execution itself.
    assert host >= isolated


def test_bwrap_staging_cache_false_bypasses_cache(tmp_path, monkeypatch):
    from sandboxlab.backends import bwrap as bw

    def forbidden(*args):
        raise AssertionError("a cache não devia ser consultada")

    monkeypatch.setattr("sandboxlab.core.staging.stage_with_cache", forbidden)
    req = _req(tmp_path)
    ctx = _ctx(tmp_path)
    entry = bw.BwrapBackend()._stage_inputs(req, ctx, use_cache=False)
    assert entry == "/sandbox/prog"
    assert (ctx.sandbox_dir / "prog").read_bytes() == req.binary.read_bytes()


def test_bwrap_execute_propagates_staging_cache_setting(tmp_path, monkeypatch):
    from sandboxlab.backends import bwrap as bw

    seen = {}
    backend = bw.BwrapBackend()

    def stage(req, ctx, overlay_ok=False, use_cache=True):
        seen["use_cache"] = use_cache
        ctx.sandbox_dir.mkdir(parents=True, exist_ok=True)
        ctx.writable_dir.mkdir(parents=True, exist_ok=True)
        return "/sandbox/prog"

    def run(req, ctx, profile, caps, settings=None):
        return RawResult(
            exit_code=0,
            signal=None,
            timed_out=False,
            stdout=b"",
            stderr=b"",
            wall_time_ms=1,
        )

    monkeypatch.setattr(backend, "_stage_inputs", stage)
    monkeypatch.setattr(backend, "_run_isolated", run)
    backend.execute(
        _req(tmp_path),
        Capabilities(platform="linux"),
        Profile(name="strict"),
        _report(),
        SimpleNamespace(staging_cache=False, use_overlay_for_bundles=False),
    )
    assert seen["use_cache"] is False


class _BwrapProc:
    pid = 999997

    def __init__(self, *args, **kwargs):
        self.returncode = 0
        for stream, data in (("stdout", b"abcdef"), ("stderr", b"12345")):
            handle = kwargs.get(stream)
            if handle is not None:
                handle.write(data)
                handle.flush()

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


def _status_pipe(monkeypatch, module, exit_code=0):
    real_pipe = module.os.pipe

    def fake_pipe():
        read, write = real_pipe()
        module.os.write(
            write,
            (
                json.dumps({"child-pid": 1})
                + "\n"
                + json.dumps({"exit-code": exit_code})
                + "\n"
            ).encode(),
        )
        module.os.close(write)
        return read, write

    monkeypatch.setattr(module.os, "pipe", fake_pipe)


def test_bwrap_marks_truncation_and_honors_settings_cap(tmp_path, monkeypatch):
    from sandboxlab.backends import bwrap as bw

    _status_pipe(monkeypatch, bw)
    monkeypatch.setattr(bw.subprocess, "Popen", _BwrapProc)
    raw = bw.BwrapBackend()._run_isolated(
        _req(tmp_path),
        _ctx(tmp_path),
        Profile(name="strict", max_output_bytes=5),
        Capabilities(platform="linux"),
        SimpleNamespace(max_output_bytes=3),
    )
    assert raw.stdout == b"abc"
    assert raw.stderr == b"123"
    assert raw.stdout_truncated is True
    assert raw.stderr_truncated is True


def test_bwrap_cancellation_kills_tree_without_false_limit(tmp_path, monkeypatch):
    from sandboxlab.backends import bwrap as bw

    event = threading.Event()
    event.set()
    _status_pipe(monkeypatch, bw, exit_code=137)
    killed = []

    class HangingProc(_BwrapProc):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.returncode = None
            self.stopped = False

        def wait(self, timeout=None):
            if not self.stopped:
                raise subprocess.TimeoutExpired("fake", timeout or 0)
            return self.returncode

    def kill_tree(proc):
        killed.append(proc.pid)
        proc.stopped = True
        proc.returncode = -9

    monkeypatch.setattr(bw.subprocess, "Popen", HangingProc)
    monkeypatch.setattr(bw, "_kill_tree", kill_tree)
    raw = bw.BwrapBackend()._run_isolated(
        _req(tmp_path, cancel_event=event),
        _ctx(tmp_path),
        Profile(name="strict"),
        Capabilities(platform="linux"),
    )
    assert raw.cancelled is True
    assert raw.killed_by_limit is None
    assert killed == [HangingProc.pid]


class _PodmanProc:
    output = (b"abcdef", b"12345")

    def __init__(self, cmd, **kwargs):
        self.cmd = cmd
        self.returncode = None
        self.communicate_timeouts = []

    def communicate(self, timeout=None):
        assert timeout is not None, "communicate sem limite"
        self.communicate_timeouts.append(timeout)
        self.returncode = 0
        return self.output

    def kill(self):
        self.returncode = -9


def _podman_req(tmp_path, **changes):
    return _req(tmp_path, network=NetworkMode.ALLOW, **changes)


def test_podman_truncates_and_uses_unique_container_names(tmp_path, monkeypatch):
    from sandboxlab.backends import podman as pm

    commands = []
    monkeypatch.setattr(
        pm.subprocess,
        "Popen",
        lambda cmd, **kwargs: commands.append(cmd) or _PodmanProc(cmd),
    )
    backend = pm.PodmanBackend()
    profile = Profile(name="lenient", network=NetworkMode.ALLOW, max_output_bytes=5)
    raw = backend._run_isolated(
        _podman_req(tmp_path),
        _ctx(tmp_path),
        profile,
        SimpleNamespace(max_output_bytes=3),
    )
    backend._run_isolated(_podman_req(tmp_path), _ctx(tmp_path), profile)
    names = [cmd[cmd.index("--name") + 1] for cmd in commands]
    assert len(set(names)) == 2
    assert all(name.startswith("sandboxlab-") for name in names)
    assert raw.stdout == b"abc" and raw.stderr == b"123"
    assert raw.stdout_truncated and raw.stderr_truncated


@pytest.mark.parametrize("cancel", [False, True])
def test_podman_timeout_and_cancel_kill_only_own_container(
    tmp_path, monkeypatch, cancel
):
    from sandboxlab.backends import podman as pm

    event = threading.Event()
    if cancel:
        event.set()
    popen_cmds = []
    kill_cmds = []
    procs = []

    def popen(cmd, **kwargs):
        proc = _PodmanProc(cmd)
        procs.append(proc)
        popen_cmds.append(cmd)
        return proc

    monkeypatch.setattr(pm.subprocess, "Popen", popen)
    monkeypatch.setattr(
        pm.subprocess,
        "run",
        lambda cmd, **kwargs: kill_cmds.append(cmd) or SimpleNamespace(returncode=0),
    )
    monkeypatch.setattr(pm, "timeout_of", lambda req, profile: 0)
    raw = pm.PodmanBackend()._run_isolated(
        _podman_req(tmp_path, cancel_event=event),
        _ctx(tmp_path),
        Profile(name="lenient", network=NetworkMode.ALLOW),
    )
    name = popen_cmds[0][popen_cmds[0].index("--name") + 1]
    assert kill_cmds == [["podman", "kill", name]]
    assert "--all" not in kill_cmds[0]
    assert raw.cancelled is cancel
    assert raw.timed_out is not cancel
    assert all(timeout is not None for timeout in procs[0].communicate_timeouts)


@pytest.mark.parametrize("mode", [NetworkMode.LOOPBACK, NetworkMode.PROXY_LOG])
def test_podman_does_not_map_special_modes_to_bridge(tmp_path, mode):
    from sandboxlab.backends.podman import PodmanBackend
    from sandboxlab.core.errors import InvalidRequestError

    with pytest.raises(InvalidRequestError, match="bridge"):
        PodmanBackend()._run_isolated(
            _req(tmp_path, network=mode),
            _ctx(tmp_path),
            Profile(name="custom", network=mode),
        )


def test_podman_refuses_unsupported_monitor(tmp_path):
    from sandboxlab.backends.podman import PodmanBackend
    from sandboxlab.core.errors import InvalidRequestError

    with pytest.raises(InvalidRequestError, match="monitor_syscalls"):
        PodmanBackend()._run_isolated(
            _podman_req(tmp_path, monitor_syscalls=True),
            _ctx(tmp_path),
            Profile(name="lenient", network=NetworkMode.ALLOW),
        )


def test_wsl_cancel_event_uses_bounded_wait(tmp_path, monkeypatch):
    from sandboxlab.backends import wsl as wm

    event = threading.Event()
    event.set()
    commands = []

    class Proc(_PodmanProc):
        pid = 4321

    monkeypatch.setattr(wm.subprocess, "Popen", lambda cmd, **kw: Proc(cmd))
    monkeypatch.setattr(
        wm.subprocess,
        "run",
        lambda cmd, **kw: commands.append(cmd) or SimpleNamespace(returncode=0),
    )
    monkeypatch.setattr(
        wm, "_wsl", lambda *args, **kwargs: SimpleNamespace(returncode=1)
    )
    ctx = RunContext(
        run_id="wsl-cancel",
        workdir=PurePosixPath("/tmp/wsl-cancel"),
        sandbox_dir=PurePosixPath("/tmp/wsl-cancel/input"),
        writable_dir=PurePosixPath("/tmp/wsl-cancel/work"),
    )
    ctx.extra["program_argv"] = ["/sandbox/prog"]
    raw = wm.WslBackend()._run_isolated(
        _req(tmp_path, cancel_event=event),
        ctx,
        Profile(name="strict"),
        Capabilities(platform="win32", wsl2=True),
    )
    assert raw.cancelled is True
    assert ["wsl.exe", "--terminate", wm.DISTRO] in commands


def test_job_objects_nonzero_is_not_limit_and_duration_is_set(tmp_path, monkeypatch):
    from sandboxlab.backends import job_objects as jo

    exe = tmp_path / "prog.exe"
    exe.write_bytes(b"MZ" + b"\0" * 20)
    event = threading.Event()
    event.set()
    req = RunRequest(
        binary=exe,
        network=NetworkMode.ALLOW,
        cancel_event=event,
    )
    profile = Profile(name="lenient", network=NetworkMode.ALLOW)
    job = object()
    terminated = []

    class Win32Job:
        JobObjectExtendedLimitInformation = 1
        JOB_OBJECT_LIMIT_PROCESS_MEMORY = 1
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 2
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 4

        @staticmethod
        def CreateJobObject(a, b):
            return job

        @staticmethod
        def QueryInformationJobObject(handle, kind):
            return {"BasicLimitInformation": {}}

        @staticmethod
        def SetInformationJobObject(*args):
            pass

        @staticmethod
        def AssignProcessToJobObject(*args):
            pass

        @staticmethod
        def TerminateJobObject(handle, code):
            terminated.append((handle, code))

    class Proc(_PodmanProc):
        _handle = 123

        def communicate(self, timeout=None):
            assert timeout is not None
            self.returncode = 23
            return b"out", b"err"

    monkeypatch.setitem(__import__("sys").modules, "win32job", Win32Job)
    monkeypatch.setattr(jo.subprocess, "Popen", lambda *args, **kw: Proc("cmd"))
    # t0, deadline em communicate_bounded, wall clock final.
    times = iter([10.0, 10.0, 10.25])
    monkeypatch.setattr(jo.time, "monotonic", lambda: next(times))
    report = _report("joblimit")
    result = jo.JobObjectsBackend().execute(
        req,
        Capabilities(platform="win32"),
        profile,
        report,
    )
    assert result.result.exit_code == 23
    assert result.result.killed_by_limit is None
    assert terminated == [(job, 1)]
    assert any("cancelada" in warning for warning in result.warnings)
    assert result.duration_ms == 250
    assert result.resources.wall_time_ms == 250
