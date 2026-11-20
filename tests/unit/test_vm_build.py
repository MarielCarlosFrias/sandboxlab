"""Unit tests for the local microVM image build (fase 9, D23)."""

import gzip
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.vm.build import (
    INIT_SCRIPT,
    build_initramfs,
    host_kernel,
    kernel_version,
)


def _have(*tools) -> bool:
    return all(shutil.which(t) for t in tools)


vm_src_tmp = Path("/tmp/sandboxlab-vm-tests")


def _module_bytes(marker: bytes = b"M") -> bytes:
    return b"\x7fELF\x02\x01\x01" + marker * 128


def _make_installed_module_image(
    base: Path, kernel: Path, modules: list[tuple[str, bytes]]
) -> Path:
    """Create a donor with the real manifest/initrd/SHA256SUMS format."""
    from sandboxlab.vm import build as vm_build

    image = base / vm_build.kernel_version(kernel)
    image.mkdir(parents=True)
    shutil.copyfile(kernel, image / "vmlinuz")
    (image / "initrd.img").write_bytes(
        vm_build.build_initramfs(b"AGENT", b"BUSYBOX", modules)
    )
    vm_build._write_manifest(image, vm_build.kernel_version(kernel), modules, "module")
    return image


@pytest.fixture(scope="module")
def agent_bytes():
    """Compile the agent once (static) for initramfs tests."""
    if not _have("gcc"):
        pytest.skip("gcc indisponível")
    from sandboxlab.vm import build as vm_build

    src = Path(vm_build.__file__).parent / "agent.c"
    out = vm_src_tmp / "agent"
    out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["gcc", "-static", "-O2", "-o", str(out), str(src)],
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode()[:300]
    return out.read_bytes()


def test_initramfs_contains_all_entries(agent_bytes):
    """The gzipped cpio must contain init, agent and bin/busybox."""
    busy = shutil.which("busybox")
    if busy is None:
        pytest.skip("busybox indisponível")
    blob = build_initramfs(agent_bytes, Path(busy).read_bytes())
    raw = gzip.decompress(blob)
    assert b"TRAILER!!!" in raw
    for name in (b"init", b"agent", b"bin/busybox"):
        assert name in raw, f"{name} em falta no initramfs"
    # init script content travels inside
    assert b"exec /agent" in raw


def test_init_script_mounts_and_execs_agent():
    assert "exec /agent" in INIT_SCRIPT
    assert "devtmpfs" in INIT_SCRIPT
    assert "vfat" in INIT_SCRIPT  # read-only input disk (§8.1.2)
    assert "/work" in INIT_SCRIPT  # writable working directory (§8.1.3)
    assert "/sandbox" in INIT_SCRIPT  # program + inputs (§8.3.1 layout)
    assert "sandboxlab_9p=1" in INIT_SCRIPT
    assert "version=9p2000.L,ro,nosuid,nodev" in INIT_SCRIPT
    assert "hostusr /usr" in INIT_SCRIPT
    assert "payload /sandbox" in INIT_SCRIPT
    assert "bundle /bundle" in INIT_SCRIPT


def test_initramfs_has_dynamic_loader_links():
    raw = gzip.decompress(build_initramfs(b"AGENT", b"BUSYBOX"))
    # newc symlink payloads are relative to the initramfs root.
    assert b"lib\x00" in raw and b"usr/lib\x00" in raw
    assert b"lib64\x00" in raw and b"usr/lib64\x00" in raw


def test_kernel_9p_status_and_manifest(tmp_path, monkeypatch):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"K")
    config = tmp_path / "config"
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: config)
    config.write_text(
        "CONFIG_NET_9P=y\nCONFIG_NET_9P_VIRTIO=y\nCONFIG_9P_FS=y\n",
        encoding="utf-8",
    )
    assert vm_build.kernel_9p_status(kernel) == "builtin"
    config.write_text("CONFIG_NET_9P=y\nCONFIG_9P_FS=m\n", encoding="utf-8")
    assert vm_build.kernel_9p_status(kernel) == "unavailable"
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: None)
    assert vm_build.kernel_9p_status(kernel) == "unknown"

    image = tmp_path / "image"
    image.mkdir()
    vm_build._write_manifest(image, "test", [], "builtin", "builtin")
    metadata = json.loads((image / "image.json").read_text())
    assert metadata["9p"] == "builtin"


def test_initramfs_carries_the_guest_modules():
    """Modules for vsock travel inside the initramfs and are insmod'ed."""
    busy = shutil.which("busybox")
    if busy is None:
        pytest.skip("busybox indisponível")
    blob = build_initramfs(
        b"AGENT", Path(busy).read_bytes(), [("virtio_vsock.ko", b"MODULE")]
    )
    raw = gzip.decompress(blob)
    assert b"modules/virtio_vsock.ko" in raw
    assert b"insmod /modules/virtio_vsock.ko" in raw


def test_parse_kernel_config():
    from sandboxlab.vm.build import parse_kernel_config

    values = parse_kernel_config(
        "# comment\nCONFIG_VIRTIO_VSOCKETS=y\nCONFIG_MODULES=m\n"
    )
    assert values["CONFIG_VIRTIO_VSOCKETS"] == "y"
    assert values["CONFIG_MODULES"] == "m"


def test_kernel_without_vsock_fails_closed(tmp_path, monkeypatch):
    """A kernel that cannot speak vsock must stop the image build."""
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.8.0-test"
    kernel.write_bytes(b"\x00")
    config = tmp_path / "config"
    config.write_text("CONFIG_VIRTIO_VSOCKETS=m\n", encoding="utf-8")
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: config)
    monkeypatch.setattr(vm_build, "modules_root", lambda k: tmp_path / "no-modules")
    with pytest.raises(IsolationUnavailableError) as excinfo:
        vm_build.collect_vsock_modules(kernel)
    assert "vsock" in excinfo.value.message.lower()


def test_kernel_with_builtin_vsock_needs_no_modules(tmp_path, monkeypatch):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.8.0-test"
    kernel.write_bytes(b"\x00")
    config = tmp_path / "config"
    config.write_text("CONFIG_VIRTIO_VSOCKETS=y\n", encoding="utf-8")
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: config)
    assert vm_build.collect_vsock_modules(kernel) == []


def test_kernel_version_parsing():
    assert kernel_version(Path("/boot/vmlinuz-6.8.0-45-generic")) == (
        "6.8.0-45-generic"
    )
    # a kernel that is not named vmlinuz-<version> uses its folder name
    assert kernel_version(Path("/kernels/6.12.114/vmlinuz")) == "6.12.114"


@pytest.mark.skipif(
    not _have("gcc") or host_kernel() is None or shutil.which("busybox") is None,
    reason="gcc/busybox/kernel indisponíveis",
)
def test_build_local_image_end_to_end(tmp_path):
    """Full local build: compiles, assembles, writes manifest + SHA256SUMS."""
    from sandboxlab.core.errors import IsolationUnavailableError
    from sandboxlab.vm.build import build_local_image

    try:
        dest = build_local_image(version="teste", dest_base=tmp_path)
    except IsolationUnavailableError as exc:
        # Fail closed is also a valid outcome: the host kernel may not
        # support virtio-vsock (the agent's only channel).
        assert "vsock" in exc.message.lower()
        return
    assert (dest / "vmlinuz").is_file()
    assert (dest / "initrd.img").stat().st_size > 100_000
    assert (dest / "image.json").is_file()
    sums = (dest / "SHA256SUMS").read_text()
    assert "vmlinuz" in sums and "initrd.img" in sums


def test_agent_self_tests_compile_and_pass(tmp_path):
    """Compile the agent's AGENT_TEST harness and run it (gcc only)."""
    if not _have("gcc"):
        pytest.skip("gcc indisponível")
    from sandboxlab.vm import build as vm_build

    src = Path(vm_build.__file__).parent / "agent.c"
    out = tmp_path / "agent-test"
    proc = subprocess.run(
        ["gcc", "-DAGENT_TEST", "-O2", "-Wall", "-o", str(out), str(src)],
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode()[:300]
    run = subprocess.run([str(out)], capture_output=True, timeout=30, check=False)
    assert run.returncode == 0
    assert b"ALL OK" in run.stdout


def test_extract_modules_roundtrip():
    """Modules packed by build_initramfs come back out verbatim."""
    from sandboxlab.vm.build import build_initramfs, extract_modules_from_initrd

    modules = [
        ("virtio_vsock.ko", b"\x7fELF\x02\x01\x01" + b"M" * 200),
        ("vmw_vsock.ko", b"\x7fELF\x02\x01\x01" + b"N" * 300),
    ]
    blob = build_initramfs(b"AGENT" + b"\x00" * 64, b"BUSYBOX" + b"\x00" * 64, modules)
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".img", delete=False) as fh:
        fh.write(blob)
        path = Path(fh.name)
    try:
        extracted = extract_modules_from_initrd(path)
    finally:
        path.unlink(missing_ok=True)
    names = [n for n, _ in extracted]
    assert "virtio_vsock.ko" in names and "vmw_vsock.ko" in names
    by_name = dict(extracted)
    assert by_name["virtio_vsock.ko"] == modules[0][1]
    assert by_name["vmw_vsock.ko"] == modules[1][1]
    # the init/agent/busybox entries are NOT reported as modules
    assert not any(n in ("init", "agent", "bin/busybox") for n in names)


def test_extract_modules_from_image_without_modules(tmp_path):
    """An initrd without modules yields [] (not an error)."""
    from sandboxlab.vm.build import build_initramfs, extract_modules_from_initrd

    blob = build_initramfs(b"AGENT" + b"\x00" * 8, b"BUSYBOX" + b"\x00" * 8)
    path = tmp_path / "initrd.img"
    path.write_bytes(blob)
    assert extract_modules_from_initrd(path) == []


@pytest.mark.skipif(
    not _have("gcc") or host_kernel() is None or shutil.which("busybox") is None,
    reason="gcc/busybox/kernel indisponíveis",
)
def test_rebuild_reusing_installed_kernel(tmp_path, monkeypatch):
    """Regression: --kernel pointing INTO the image dir must not copy the
    kernel onto itself (SameFileError from a real user run)."""
    from sandboxlab.vm.build import build_local_image

    base = tmp_path / "vm"
    img = base / "fakekernel"
    img.mkdir(parents=True)
    kernel = host_kernel()
    (img / "vmlinuz").write_bytes(
        kernel.read_bytes()[:65536]
    )  # small stand-in, same path shape
    from sandboxlab.vm import build as vm_build

    config = tmp_path / "config"
    config.write_text("CONFIG_VIRTIO_VSOCKETS=y\n", encoding="utf-8")
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: config)
    out = build_local_image(kernel=img / "vmlinuz", dest_base=base)
    assert out == img
    assert (out / "initrd.img").is_file()


def test_host_vsock_modules_require_matching_vermagic(tmp_path, monkeypatch):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.12.114"
    kernel.write_bytes(b"KERNEL")
    config = tmp_path / "config"
    config.write_text("CONFIG_VIRTIO_VSOCKETS=m\n", encoding="utf-8")
    root = tmp_path / "modules"
    module = root / "kernel" / "drivers" / "virtio_vsock.ko"
    module.parent.mkdir(parents=True)
    module.write_bytes(_module_bytes())
    (root / "modules.dep").write_text(
        "kernel/drivers/virtio_vsock.ko:\n", encoding="utf-8"
    )
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: config)
    monkeypatch.setattr(vm_build, "modules_root", lambda k: root)
    monkeypatch.setattr(
        vm_build, "_module_vermagic", lambda path: "6.12.114 SMP preempt"
    )

    modules = vm_build.collect_vsock_modules(kernel)
    assert modules == [("virtio_vsock.ko", _module_bytes())]

    monkeypatch.setattr(
        vm_build, "_module_vermagic", lambda path: "6.12.113 SMP preempt"
    )
    with pytest.raises(IsolationUnavailableError, match="incompatível"):
        vm_build.collect_vsock_modules(kernel)


def test_reuse_vsock_modules_from_same_verified_kernel(tmp_path, monkeypatch):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.12.114"
    kernel.write_bytes(b"EXACT-KERNEL")
    expected = [("virtio_vsock.ko", _module_bytes())]
    base = tmp_path / "images"
    _make_installed_module_image(base, kernel, expected)
    monkeypatch.setattr(vm_build, "_module_vermagic", lambda path: "6.12.114 SMP")

    assert vm_build._reuse_vsock_modules(base, kernel) == expected


@pytest.mark.parametrize("problem", ["release", "kernel_hash", "vermagic", "sums"])
def test_reuse_vsock_modules_rejects_incompatible_donor(tmp_path, monkeypatch, problem):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.12.114"
    kernel.write_bytes(b"EXACT-KERNEL")
    modules = [("virtio_vsock.ko", _module_bytes())]
    base = tmp_path / "images"
    image = _make_installed_module_image(base, kernel, modules)
    vermagic = "6.12.114 SMP"

    if problem == "release":
        kernel = tmp_path / "vmlinuz-6.12.115"
        kernel.write_bytes(b"EXACT-KERNEL")
    elif problem == "kernel_hash":
        kernel.write_bytes(b"DIFFERENT-KERNEL")
    elif problem == "vermagic":
        vermagic = "6.12.113 SMP"
    else:
        with (image / "initrd.img").open("ab") as fh:
            fh.write(b"TAMPERED")

    monkeypatch.setattr(vm_build, "_module_vermagic", lambda path: vermagic)
    assert vm_build._reuse_vsock_modules(base, kernel) == []


def test_unknown_vsock_fails_before_creating_destination(tmp_path, monkeypatch):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.12.114"
    kernel.write_bytes(b"KERNEL")
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: None)
    monkeypatch.setattr(vm_build.shutil, "which", lambda tool: "/bin/true")
    dest_base = tmp_path / "images"

    with pytest.raises(IsolationUnavailableError) as excinfo:
        vm_build.build_local_image(kernel=kernel, dest_base=dest_base)
    message = excinfo.value.message.lower()
    assert "desconhecido" in message
    assert "mesmo kernel" in message
    assert not dest_base.exists()


def test_manifest_distinguishes_unknown_builtin_and_module(tmp_path):
    from sandboxlab.vm import build as vm_build

    image = tmp_path / "image"
    image.mkdir()
    vm_build._write_manifest(image, "6.12.114")
    metadata = json.loads((image / "image.json").read_text())
    assert metadata["vsock"] == "unknown"
    assert metadata["guest_modules"] == []

    vm_build._write_manifest(image, "6.12.114", [], "builtin")
    metadata = json.loads((image / "image.json").read_text())
    assert metadata["vsock"] == "builtin"

    modules = [("virtio_vsock.ko", _module_bytes())]
    vm_build._write_manifest(image, "6.12.114", modules, "module")
    metadata = json.loads((image / "image.json").read_text())
    assert metadata["vsock"] == "module"
    assert metadata["guest_modules"] == ["virtio_vsock.ko"]

    with pytest.raises(IsolationUnavailableError, match="incoerente"):
        vm_build._write_manifest(image, "6.12.114", [], "module")


def test_existing_builtin_image_is_a_verified_noop(tmp_path, monkeypatch):
    """Existing 6.12.114-style images need no config just to remain installed."""
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.12.114"
    kernel.write_bytes(b"KERNEL-6.12.114")
    image = tmp_path / "images" / "6.12.114"
    image.mkdir(parents=True)
    shutil.copyfile(kernel, image / "vmlinuz")
    (image / "initrd.img").write_bytes(vm_build.build_initramfs(b"AGENT", b"BUSYBOX"))
    vm_build._write_manifest(image, "6.12.114", [], "builtin")
    monkeypatch.setattr(vm_build, "kernel_config_path", lambda k: None)
    monkeypatch.setattr(vm_build.shutil, "which", lambda tool: "/bin/true")

    def unexpected_compile(src, out):
        raise AssertionError("an up-to-date installed image must not rebuild")

    monkeypatch.setattr(vm_build, "_compile", unexpected_compile)
    before = {
        path.name: path.read_bytes() for path in image.iterdir() if path.is_file()
    }
    assert (
        vm_build.build_local_image(kernel=kernel, dest_base=tmp_path / "images")
        == image
    )
    after = {path.name: path.read_bytes() for path in image.iterdir() if path.is_file()}
    assert after == before


def test_module_paths_cannot_traverse(tmp_path):
    from sandboxlab.vm import build as vm_build

    with pytest.raises(IsolationUnavailableError, match="inseguro"):
        vm_build.build_initramfs(
            b"AGENT", b"BUSYBOX", [("../../escape.ko", _module_bytes())]
        )

    root = tmp_path / "modules"
    root.mkdir()
    target = root / "virtio_vsock.ko"
    target.write_bytes(_module_bytes())
    (root / "modules.dep").write_text(
        "virtio_vsock.ko: ../../outside.ko\n", encoding="utf-8"
    )
    with pytest.raises(IsolationUnavailableError, match="inseguro"):
        vm_build.module_dependencies(root, target)


@pytest.mark.parametrize("version", ["../escape", "nested/image", ".."])
def test_image_version_cannot_traverse(tmp_path, monkeypatch, version):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "vmlinuz-6.12.114"
    kernel.write_bytes(b"KERNEL")
    monkeypatch.setattr(vm_build.shutil, "which", lambda tool: "/bin/true")
    with pytest.raises(IsolationUnavailableError, match="insegura"):
        vm_build.build_local_image(
            version=version, kernel=kernel, dest_base=tmp_path / "images"
        )
    assert not (tmp_path / "escape").exists()


def test_custom_kernel_config_is_found_next_to_vmlinuz(tmp_path, monkeypatch):
    from sandboxlab.vm import build as vm_build

    kernel = tmp_path / "6.12.114" / "vmlinuz"
    kernel.parent.mkdir()
    kernel.write_bytes(b"KERNEL")
    config = kernel.parent / "config"
    config.write_text("CONFIG_VIRTIO_VSOCKETS=y\n", encoding="utf-8")
    monkeypatch.delenv("SANDBOXLAB_VM_KERNEL_CONFIG", raising=False)

    assert vm_build.kernel_config_path(kernel) == config
    assert vm_build.kernel_has_vsock_builtin(kernel) is True
