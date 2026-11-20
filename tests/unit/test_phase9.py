"""Unit tests: syscall observation (fase 8 t2) + microVM backend (fase 9)."""

from pathlib import Path

import pytest

from sandboxlab.backends.base import RunContext
from sandboxlab.backends.bwrap import build_argv
from sandboxlab.backends.qemu_vm import (
    VsockAgent,
    build_qemu_command,
    guest_cid_for,
)
from sandboxlab.core.models import Capabilities, Profile, RunRequest
from sandboxlab.monitor.syscalls import parse_failed_syscalls, syscall_trace_set

# --- syscall observation -----------------------------------------------------


STRACE_SAMPLE = """
1234  ptrace(PTRACE_ATTACH, 999)         = -1 EPERM (Operation not permitted)
1234  mount("/dev/sda1", "/mnt", ...)    = -1 EPERM (Operation not permitted)
1234  execve("/bin/ls", ["ls"], 0x0)     = 0
1234  open("/etc/shadow", O_RDONLY)      = -1 EACCES (Permission denied)
1234  bpf(BPF_MAP_CREATE, ...)           = -1 ENOSYS (Function not implemented)
1234  bpf(BPF_MAP_CREATE, ...)           = -1 ENOSYS (Function not implemented)
1234  read(3, "x", 1)                    = -1 ENOENT (No such file or directory)
"""


def test_parse_failed_syscalls_filters_and_aggregates():
    blocked = parse_failed_syscalls(STRACE_SAMPLE)
    joined = "; ".join(blocked)
    assert "ptrace" in joined and "mount" in joined
    assert "bpf (ENOSYS) ×2" in joined  # aggregated with count
    assert "execve" not in joined  # succeeded → not listed
    assert "ENOENT" not in joined  # normal failure → excluded


def test_trace_set_grows_with_monitor_syscalls():
    base = syscall_trace_set(False)
    assert "connect" in base and "ptrace" not in base
    full = syscall_trace_set(True)
    assert "ptrace" in full and "unshare" in full and "connect" in full


def _ctx(tmp_path) -> RunContext:
    (tmp_path / "input").mkdir(exist_ok=True)
    (tmp_path / "work").mkdir(exist_ok=True)
    ctx = RunContext(
        run_id="t1",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "input",
        writable_dir=tmp_path / "work",
    )
    ctx.extra["program_argv"] = ["/sandbox/prog"]
    return ctx


def _req(tmp_path, **kw) -> RunRequest:
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF-fake")
    return RunRequest(binary=binary, **kw)


def test_argv_trace_set_follows_profile(tmp_path):
    import sandboxlab.backends.bwrap as bw

    monkey = pytest.MonkeyPatch()
    monkey.setattr(bw, "strace_available", lambda: True)
    caps = Capabilities(platform="linux", systemd_run_user=False)

    argv_plain, _ = build_argv(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), caps, 5
    )
    e = argv_plain[argv_plain.index("-e") + 1]
    assert "connect" in e and "ptrace" not in e

    argv_full, _ = build_argv(
        _req(tmp_path),
        _ctx(tmp_path),
        Profile(name="paranoico", monitor_syscalls=True),
        caps,
        5,
    )
    e2 = argv_full[argv_full.index("-e") + 1]
    assert "ptrace" in e2 and "unshare" in e2
    monkey.undo()


# --- microVM backend (fase 9) -------------------------------------------------


def test_qemu_command_microvm_kvm(tmp_path):
    caps = Capabilities(
        platform="linux", vm_accel="kvm", cpu_count=4, ram_total_mb=8000
    )
    img = tmp_path
    cmd = build_qemu_command(
        _req(tmp_path, memory_mb=256),
        _ctx(tmp_path),
        Profile(name="vm-paranoico"),
        caps,
        img,
        42,
    )
    joined = " ".join(cmd)
    assert "-machine microvm,accel=kvm" in joined
    assert "-nodefaults" in cmd and "-nic" in cmd and "none" in cmd
    assert "-m 256" in joined
    # microvm has no PCI bus: the vsock device goes over virtio-mmio (D24)
    assert "vhost-vsock-device,guest-cid=42" in joined
    assert "vhost-vsock-pci" not in joined
    # initramfs-only layout (D23): no rootfs drive, boot straight to /init
    assert "rootfs.img" not in joined
    assert "rdinit=/init" in joined
    assert "-drive" not in joined  # sem disco de entradas (vsock)
    # the initramfs of a locally built image is initrd.img (not "initrd")
    assert str(tmp_path / "initrd.img") in joined


def test_qemu_command_q35_whpx(tmp_path):
    caps = Capabilities(platform="win32", vm_accel="whpx", cpu_count=2)
    cmd = build_qemu_command(
        _req(tmp_path, memory_mb=256),
        _ctx(tmp_path),
        Profile(name="vm-paranoico"),
        caps,
        tmp_path,
        7,
    )
    joined = " ".join(cmd)
    assert "-machine q35" in joined and "-accel whpx" in joined
    # q35 has a PCI bus: the vsock device is a PCI device there
    assert "vhost-vsock-pci,guest-cid=7" in joined


def test_qemu_command_input_disk_and_console(tmp_path):
    caps = Capabilities(platform="linux", vm_accel="kvm", cpu_count=2)
    disk = tmp_path / "inputs.vfat"
    disk.write_bytes(b"\0" * 16)
    console = tmp_path / "console.log"
    cmd = build_qemu_command(
        _req(tmp_path),
        _ctx(tmp_path),
        Profile(name="vm-paranoico"),
        caps,
        tmp_path,
        9,
        input_disk=disk,
        console_log=console,
    )
    joined = " ".join(cmd)
    assert "readonly=on" in joined
    assert "virtio-blk-device,drive=inputs" in joined
    assert f"-serial file:{console}" in joined


def test_qemu_command_9p_exports_are_explicit_and_read_only(tmp_path):
    payload = tmp_path / "payload"
    bundle = tmp_path / "bundle"
    payload.mkdir()
    bundle.mkdir()
    cmd = build_qemu_command(
        _req(tmp_path),
        _ctx(tmp_path),
        Profile(name="vm-paranoico"),
        Capabilities(platform="linux", vm_accel="kvm"),
        tmp_path,
        42,
        ninep_mounts={"hostusr": Path("/usr"), "payload": payload, "bundle": bundle},
    )
    joined = " ".join(cmd)
    assert "sandboxlab_9p=1" in joined
    assert cmd.count("-fsdev") == 3
    assert joined.count("security_model=none,readonly=on") == 3
    assert joined.count("virtio-9p-device") == 3
    for tag in ("hostusr", "payload", "bundle"):
        assert f"mount_tag={tag}" in joined
    assert "path=/usr" in joined
    assert "-drive" not in cmd


def test_initrd_path_prefers_initrd_img(tmp_path):
    from sandboxlab.backends.qemu_vm import initrd_path

    (tmp_path / "initrd.img").write_bytes(b"a")
    assert initrd_path(tmp_path).name == "initrd.img"
    other = tmp_path / "other"
    other.mkdir()
    (other / "initrd").write_bytes(b"b")
    assert initrd_path(other).name == "initrd"


def test_run_id_from_workdir():
    from sandboxlab.backends.qemu_vm import run_id_from_workdir

    assert run_id_from_workdir("sandboxlab-abc123-9f8e7d6c") == "abc123"


def test_reserve_guest_cid_is_exclusive():
    """Two concurrent VMs must not share a CID."""
    from sandboxlab.backends.qemu_vm import release_guest_cid, reserve_guest_cid

    cid1, handle1 = reserve_guest_cid("abcdef123456")
    try:
        cid2, handle2 = reserve_guest_cid("abcdef123456")
        try:
            assert cid1 != cid2
            assert 3 <= cid1 <= 65535 and 3 <= cid2 <= 65535
        finally:
            release_guest_cid(handle2)
    finally:
        release_guest_cid(handle1)


def test_console_tail_reads_the_guest_log(tmp_path):
    from sandboxlab.backends.qemu_vm import console_tail

    log = tmp_path / "console.log"
    log.write_text("boot ok\nvsock ready\n", encoding="utf-8")
    assert "vsock ready" in console_tail(log)
    assert console_tail(tmp_path / "missing.log") == ""


def test_vm_available_requires_image_and_accel():
    from sandboxlab.backends.qemu_vm import QemuVmBackend

    b = QemuVmBackend()
    assert b.is_available(Capabilities(platform="linux")) is False
    assert (
        b.is_available(Capabilities(platform="linux", kvm=True, vm_installed=True))
        is False
    )  # qemu binary missing in test env? -> check which


def test_guest_cid_stable_and_in_range():
    c1 = guest_cid_for("abc123")
    assert 3 <= c1 <= 65535
    assert guest_cid_for("abc123") == c1


def test_vsock_agent_framing():
    class FakeSock:
        def __init__(self):
            self.sent = b""
            self.inbox = [b'{"event":"stdout","data":"ola"}\n']

        def sendall(self, data):
            self.sent += data

        def recv(self, n):
            return self.inbox.pop(0) if self.inbox else b""

        def settimeout(self, t):
            pass

    sock = FakeSock()
    agent = VsockAgent(sock)
    agent.send({"cmd": "exec"})
    assert sock.sent.endswith(b"\n")
    msg = agent.recv(timeout_s=1)
    assert msg == {"event": "stdout", "data": "ola"}


def test_select_backend_hint_for_level0():
    from sandboxlab.backends import select_backend
    from sandboxlab.core.errors import IsolationUnavailableError
    from sandboxlab.profiles.loader import get_profile

    caps = Capabilities(
        platform="linux", bwrap=True, bwrap_works=True, cgroups_v2=True, seccomp=True
    )
    with pytest.raises(IsolationUnavailableError) as excinfo:
        select_backend(caps, get_profile("vm-paranoico"))
    assert "vm install" in excinfo.value.message
    assert excinfo.value.exit_code == 3


def test_qemu_command_has_no_duplicate_options(tmp_path):
    """Regression: -cpu host appeared twice (harmless but sloppy)."""
    from sandboxlab.backends.base import RunContext
    from sandboxlab.backends.qemu_vm import build_qemu_command
    from sandboxlab.core.models import Capabilities, Profile, RunRequest

    (tmp_path / "input").mkdir()
    (tmp_path / "work").mkdir()
    ctx = RunContext(
        run_id="t1",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "input",
        writable_dir=tmp_path / "work",
    )
    ctx.extra["program_argv"] = ["/sandbox/x"]
    prog = tmp_path / "prog"
    prog.write_bytes(b"\x7fELFfake")
    req = RunRequest(binary=prog, memory_mb=256)
    caps = Capabilities(platform="linux", vm_accel="kvm", cpu_count=4)
    cmd = build_qemu_command(
        req, ctx, Profile(name="vm-paranoico"), caps, tmp_path, 42, None, None
    )
    assert cmd.count("-cpu") == 1
    assert cmd.count("-machine") == 1
    assert cmd.count("-m") == 1
