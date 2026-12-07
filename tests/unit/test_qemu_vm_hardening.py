"""Focused regressions for the hardened QEMU microVM backend."""

from __future__ import annotations

import base64
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import sandboxlab.backends.qemu_vm as qemu
from sandboxlab.core.errors import InternalError, InvalidRequestError
from sandboxlab.core.models import Capabilities, Profile, RunRequest


class FakeProc:
    def __init__(self, pid: int = 4321) -> None:
        self.pid = pid
        self.waited = False

    def poll(self):
        return 0

    def wait(self, timeout=None):
        self.waited = True
        return 0

    def kill(self):
        return None


class FakeSampler:
    def __init__(self, pid: int) -> None:
        self.cpu_time_ms = 12
        self.peak_memory_mb = 34.0
        self.max_processes = 2

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None


class FakeAgent:
    def __init__(self, events=(), on_recv=None) -> None:
        self.events = list(events)
        self.on_recv = on_recv
        self.sent = None
        self.closed = False
        self.last_error = None

    def send(self, message, cancel_event=None):
        self.sent = message

    def recv(self, timeout_s):
        if self.on_recv is not None:
            self.on_recv()
        if self.events:
            return self.events.pop(0)
        self.closed = True
        self.last_error = "EOF de teste"
        return None

    def close(self):
        self.closed = True


def output_event(stream: str, data: bytes) -> dict:
    return {
        "event": stream,
        "data_b64": base64.b64encode(data).decode("ascii"),
    }


def successful_events() -> list[dict]:
    return [
        output_event("stdout", b"abcdef"),
        output_event("stderr", b"xyz"),
        {"event": "result", "exit_code": 7, "signal": 9, "timed_out": True},
        {"event": "fs_diff", "created": [{"path": ".hidden", "size": 1}]},
    ]


def install_fake_run(monkeypatch, tmp_path: Path, agent, clock=None):
    workdir = tmp_path / "work"
    image = tmp_path / "image"
    workdir.mkdir()
    image.mkdir()
    binary = tmp_path / "program"
    binary.write_bytes(b"ELF")
    req = RunRequest(
        binary=binary,
        timeout_s=3,
        memory_mb=128,
        max_processes=8,
        cpu_percent=50,
    )
    proc = FakeProc()
    released = []
    monkeypatch.setattr(qemu, "reserve_guest_cid", lambda run_id: (33, object()))
    monkeypatch.setattr(qemu, "release_guest_cid", released.append)
    monkeypatch.setattr(qemu.subprocess, "Popen", lambda *a, **kw: proc)
    monkeypatch.setattr(
        qemu.QemuVmBackend, "_build_input_disk", lambda self, req, wd: None
    )
    monkeypatch.setattr("sandboxlab.monitor.resources.ResourceSampler", FakeSampler)
    monkeypatch.setattr("sandboxlab.core.runlog.runs_dir", lambda: tmp_path / "runs")

    def connect(cid, cancel_event=None):
        if clock is not None:
            clock.now += 20.0
        return agent

    monkeypatch.setattr(qemu, "connect_agent", connect)
    if clock is not None:
        monkeypatch.setattr(qemu.time, "monotonic", lambda: clock.now)
    return req, workdir, image, proc, released


def test_guest_cid_accepts_alphanumeric_ids():
    value = qemu.guest_cid_for("run-Z09alpha")
    assert 3 <= value <= 65535
    assert value == qemu.guest_cid_for("run-Z09alpha")
    assert value != qemu.guest_cid_for("run-Z09alphb")


def test_output_capture_is_bounded_and_live(tmp_path, monkeypatch):
    monkeypatch.setattr("sandboxlab.core.runlog.runs_dir", lambda: tmp_path / "runs")
    capture = qemu._OutputCapture("abcXYZ", 4)
    capture.append("stdout", b"abcdef")
    capture.append("stderr", b"12345")
    # The bytes are visible BEFORE close and the files are capped as well.
    assert (tmp_path / "runs/abcXYZ/stdout.log").read_bytes() == b"abcd"
    assert (tmp_path / "runs/abcXYZ/stderr.log").read_bytes() == b"1234"
    assert bytes(capture.stdout) == b"abcd"
    assert bytes(capture.stderr) == b"1234"
    assert capture.stdout_truncated and capture.stderr_truncated
    capture.close()


def test_output_limit_uses_stricter_profile_and_settings():
    profile = Profile(name="vm", max_output_bytes=500)
    assert qemu._output_limit(profile, SimpleNamespace(max_output_bytes=200)) == 200
    assert qemu._output_limit(profile, SimpleNamespace(max_output_bytes=900)) == 500
    assert qemu._output_limit(profile, None) == 500


def test_run_consumes_result_flags_caps_output_and_excludes_boot(tmp_path, monkeypatch):
    agent = FakeAgent(successful_events())
    clock = SimpleNamespace(now=100.0)
    req, workdir, image, proc, released = install_fake_run(
        monkeypatch, tmp_path, agent, clock
    )
    backend = qemu.QemuVmBackend()
    boot_ms, raw, entries = backend._run_in_vm(
        req,
        workdir,
        image,
        Capabilities(platform="linux", vm_accel="kvm", cpu_count=2),
        profile=Profile(name="vm", max_output_bytes=4),
        settings=SimpleNamespace(max_output_bytes=6),
        run_id="abcXYZ",
    )
    assert boot_ms == 20_000
    assert raw.wall_time_ms < 1_000  # twenty boot seconds are not program time
    assert raw.exit_code == 7 and raw.signal == 9 and raw.timed_out
    assert raw.stdout == b"abcd" and raw.stdout_truncated
    assert raw.stderr == b"xyz" and not raw.stderr_truncated
    assert entries[0]["path"] == ".hidden"
    assert agent.sent["limits"]["cpu_percent"] == 50
    assert agent.sent["limits"]["timeout_s"] == 3
    assert any("cpu_percent=50%" in note for note in raw.monitors_unavailable)
    assert agent.closed and proc.waited and len(released) == 1
    assert (tmp_path / "runs/abcXYZ/stdout.log").read_bytes() == b"abcd"


def test_cancel_during_boot_returns_cancelled_and_cleans_up(tmp_path, monkeypatch):
    event = threading.Event()
    event.set()
    req, workdir, image, proc, released = install_fake_run(
        monkeypatch, tmp_path, FakeAgent(successful_events())
    )
    req.cancel_event = event
    monkeypatch.setattr(qemu, "connect_agent", lambda cid, cancel_event=None: None)
    _boot_ms, raw, entries = qemu.QemuVmBackend()._run_in_vm(
        req,
        workdir,
        image,
        Capabilities(platform="linux", vm_accel="kvm"),
        profile=Profile(name="vm"),
        run_id="cancelBoot1",
    )
    assert raw.cancelled and not raw.timed_out and raw.exit_code is None
    assert raw.wall_time_ms == 0 and entries == []
    assert proc.waited and len(released) == 1


def test_cancel_during_exec_is_not_timeout(tmp_path, monkeypatch):
    event = threading.Event()
    agent = FakeAgent(on_recv=event.set)
    req, workdir, image, proc, released = install_fake_run(monkeypatch, tmp_path, agent)
    req.cancel_event = event
    _, raw, _ = qemu.QemuVmBackend()._run_in_vm(
        req,
        workdir,
        image,
        Capabilities(platform="linux", vm_accel="kvm"),
        profile=Profile(name="vm"),
        run_id="cancelExec1",
    )
    assert raw.cancelled and not raw.timed_out
    assert agent.closed and proc.waited and len(released) == 1


def test_agent_eof_without_result_is_error_not_success(tmp_path, monkeypatch):
    agent = FakeAgent()  # immediate EOF
    req, workdir, image, proc, released = install_fake_run(monkeypatch, tmp_path, agent)
    with pytest.raises(InternalError, match="EOF de teste"):
        qemu.QemuVmBackend()._run_in_vm(
            req,
            workdir,
            image,
            Capabilities(platform="linux", vm_accel="kvm"),
            profile=Profile(name="vm"),
            run_id="eofCase1",
        )
    assert agent.closed and proc.waited and len(released) == 1


def test_input_disk_error_releases_cid(tmp_path, monkeypatch):
    released = []
    monkeypatch.setattr(qemu, "reserve_guest_cid", lambda run_id: (4, object()))
    monkeypatch.setattr(qemu, "release_guest_cid", released.append)
    monkeypatch.setattr(
        qemu.QemuVmBackend,
        "_build_input_disk",
        lambda self, req, wd: (_ for _ in ()).throw(InternalError("mkfs falhou")),
    )
    monkeypatch.setattr("sandboxlab.core.runlog.runs_dir", lambda: tmp_path / "runs")
    binary = tmp_path / "program"
    binary.write_bytes(b"x")
    with pytest.raises(InternalError, match="mkfs falhou"):
        qemu.QemuVmBackend()._run_in_vm(
            RunRequest(binary=binary),
            tmp_path,
            tmp_path,
            Capabilities(platform="linux"),
            run_id="diskError1",
        )
    assert len(released) == 1


def test_bundle_entrypoint_is_contained_and_file_entrypoint_is_rejected(tmp_path):
    folder = tmp_path / "bundle"
    folder.mkdir()
    (folder / "main.py").write_text("print('ok')", encoding="utf-8")
    qemu._validate_vm_request(RunRequest(binary=folder, entrypoint="main.py"))
    with pytest.raises(InvalidRequestError):
        qemu._validate_vm_request(RunRequest(binary=folder, entrypoint="../main.py"))
    binary = tmp_path / "program"
    binary.write_bytes(b"x")
    with pytest.raises(InvalidRequestError, match="entrypoint"):
        qemu._validate_vm_request(RunRequest(binary=binary, entrypoint="main"))


def test_warm_9p_bundle_staging_enforces_configured_limits(tmp_path):
    bundle = tmp_path / "app"
    bundle.mkdir()
    (bundle / "main.py").write_text("print('ok')", encoding="utf-8")
    stage_root = tmp_path / "stage"
    stage_root.mkdir()
    settings = SimpleNamespace(max_bundle_bytes=1, max_bundle_files=10)

    with pytest.raises(InvalidRequestError, match="limite atual"):
        qemu._stage_9p_mounts(
            RunRequest(binary=bundle, entrypoint="main.py"),
            tmp_path / "work",
            stage_root=stage_root,
            settings=settings,
        )
    assert not (stage_root / "bundle" / "main.py").exists()


def test_9p_python_and_bundle_argv_use_only_explicit_mounts(tmp_path):
    program = tmp_path / "main.py"
    program.write_text("print('dynamic')", encoding="utf-8")
    argv, target = qemu._program_argv_for(RunRequest(binary=program), True)
    assert target == "/sandbox/main.py"
    assert argv[:3] == ["/usr/bin/python3", "-B", target]

    bundle = tmp_path / "app"
    (bundle / "bin").mkdir(parents=True)
    entry = bundle / "bin" / "main.py"
    entry.write_text("print('bundle')", encoding="utf-8")
    argv, target = qemu._program_argv_for(
        RunRequest(binary=bundle, entrypoint="bin/main.py"), True
    )
    assert target == "/bundle/bin/main.py"
    assert argv[-1] == target

    with pytest.raises(InvalidRequestError, match="caminhos arbitrários"):
        qemu._program_argv_for(
            RunRequest(binary=program, interpreter="/etc/python"), True
        )


def test_9p_large_payload_uses_no_base64_or_vfat(tmp_path, monkeypatch):
    agent = FakeAgent(successful_events())
    req, workdir, image, proc, released = install_fake_run(monkeypatch, tmp_path, agent)
    large = tmp_path / "large.py"
    large.write_bytes(b"#" + b"x" * (9 * 1024 * 1024) + b"\nprint('ok')\n")
    req = RunRequest(binary=large, timeout_s=3, memory_mb=128)
    (image / "image.json").write_text('{"9p":"builtin"}', encoding="utf-8")
    monkeypatch.setattr(qemu, "_select_9p", lambda img, caps: (True, None))

    backend = qemu.QemuVmBackend()
    _boot, raw, _entries = backend._run_in_vm(
        req,
        workdir,
        image,
        Capabilities(platform="linux", vm_accel="kvm"),
        profile=Profile(name="vm"),
        run_id="large9p",
    )
    assert raw.exit_code == 7
    assert "program_b64" not in agent.sent and "inputs_b64" not in agent.sent
    assert base64.b64decode(agent.sent["program_path_b64"]) == b"/sandbox/large.py"
    assert backend._vm_details["transport"] == "9p+vsock"
    assert backend._vm_details["payload_transport"] == "9p"
    assert {m["tag"] for m in backend._vm_details["mounts"]} == {
        "hostusr",
        "payload",
        "bundle",
    }
    assert all(m["readonly"] for m in backend._vm_details["mounts"])
    assert not (workdir / "inputs.vfat").exists()
    assert proc.waited and len(released) == 1


def test_vfat_disk_needs_no_external_tools_and_fails_closed(tmp_path, monkeypatch):
    # mtools/dosfstools are irrelevant now: the writer is pure Python.
    monkeypatch.setattr(qemu.shutil, "which", lambda name: None)
    binary = tmp_path / "program"
    binary.write_bytes(b"1234")
    req = RunRequest(binary=binary)
    disk = qemu.QemuVmBackend()._build_input_disk(req, tmp_path)
    assert disk is not None and disk.name == "inputs.vfat"
    from sandboxlab.vm.fatdisk import FatDiskError, read_fat_root

    assert read_fat_root(disk)["PROGRAM"] == b"1234"

    def broken(files, image_path):
        raise FatDiskError("boom")

    monkeypatch.setattr("sandboxlab.vm.fatdisk.build_fat_image", broken)
    from sandboxlab.core.errors import InvalidRequestError

    with pytest.raises(InvalidRequestError, match="boom"):
        qemu.QemuVmBackend()._build_input_disk(req, tmp_path)


def test_vsock_recv_recovers_after_malformed_line():
    class Sock:
        def __init__(self):
            self.chunks = [b"not-json\n", b'{"event":"result","exit_code":0}\n']

        def settimeout(self, value):
            pass

        def recv(self, size):
            return self.chunks.pop(0)

    agent = qemu.VsockAgent(Sock())
    assert agent.recv(1)["exit_code"] == 0
    assert not agent.closed


def test_minimal_profile_appends_dynamic_tsc(tmp_path, monkeypatch):
    monkeypatch.setattr(qemu, "_host_tsc_khz", lambda: 3100000)
    image = tmp_path / "image"
    image.mkdir()
    (image / "vmlinuz").write_bytes(b"KERNEL")
    (image / "initrd.img").write_bytes(b"INITRD")
    (image / "image.json").write_text('{"kernel_profile":"minimal"}')
    req = RunRequest(binary=tmp_path / "prog")
    req.binary.write_bytes(b"x")
    cmd = qemu.build_qemu_command(
        req,
        qemu._ctx_for(tmp_path),
        Profile(name="vm-paranoico"),
        Capabilities(vm_accel="kvm", vm_installed=True),
        image,
        3,
    )
    append = cmd[cmd.index("-append") + 1]
    assert "tsc_early_khz=3100000" in append


def test_standard_profile_does_not_append_tsc(tmp_path, monkeypatch):
    monkeypatch.setattr(qemu, "_host_tsc_khz", lambda: 3100000)
    image = tmp_path / "image"
    image.mkdir()
    (image / "vmlinuz").write_bytes(b"KERNEL")
    (image / "initrd.img").write_bytes(b"INITRD")
    (image / "image.json").write_text('{"kernel_profile":"standard"}')
    req = RunRequest(binary=tmp_path / "prog")
    req.binary.write_bytes(b"x")
    cmd = qemu.build_qemu_command(
        req,
        qemu._ctx_for(tmp_path),
        Profile(name="vm-paranoico"),
        Capabilities(vm_accel="kvm", vm_installed=True),
        image,
        3,
    )
    append = cmd[cmd.index("-append") + 1]
    assert "tsc_early_khz" not in append


def test_tsc_parser_prefers_nominal_model_frequency():
    text = "model name : Intel(R) Core(TM) i5-4440 CPU @ 3.10GHz\ncpu MHz : 3292.459\n"
    assert qemu._tsc_khz_from_cpuinfo(text) == 3100000


def test_tsc_parser_falls_back_to_current_mhz():
    text = "cpu MHz : 3292.459\n"
    assert qemu._tsc_khz_from_cpuinfo(text) == 3292459


def test_vsock_send_honors_cancellation():
    event = threading.Event()

    class Sock:
        def settimeout(self, value):
            pass

        def send(self, view):
            event.set()
            raise TimeoutError()

    agent = qemu.VsockAgent(Sock())
    with pytest.raises(qemu._AgentCancelled):
        agent.send({"cmd": "exec"}, cancel_event=event)
