"""Unit tests: initramfs structure, guest self-test and its CLI command."""

import gzip
import shutil
from pathlib import Path

import pytest

from sandboxlab.vm.build import build_initramfs

# --- the initramfs archive -------------------------------------------------


def _cpio_entry(raw: bytes, wanted: str) -> bytes:
    """The data of one entry of a newc cpio archive."""
    pos = 0
    while pos < len(raw):
        if raw[pos : pos + 6] != b"070701":
            raise AssertionError(f"magia inválida na posição {pos}")
        fields = [
            int(raw[pos + 6 + i * 8 : pos + 6 + (i + 1) * 8], 16) for i in range(13)
        ]
        size, namesize = fields[6], fields[11]
        name = raw[pos + 110 : pos + 110 + namesize - 1].decode("ascii")
        pad = (4 - ((110 + namesize) % 4)) % 4
        data_start = pos + 110 + namesize + pad
        if name == wanted:
            return raw[data_start : data_start + size]
        if name == "TRAILER!!!":
            break
        pos = data_start + size + ((4 - (size % 4)) % 4)
    raise AssertionError(f"entrada {wanted!r} não encontrada")


def _parse_cpio(raw: bytes) -> list[tuple[str, int, int]]:
    """Parse a newc cpio into (name, mode, size) tuples."""
    out: list[tuple[str, int, int]] = []
    pos = 0
    while pos < len(raw):
        if raw[pos : pos + 6] != b"070701":
            raise AssertionError(f"magia inválida na posição {pos}")
        fields = [
            int(raw[pos + 6 + i * 8 : pos + 6 + (i + 1) * 8], 16) for i in range(13)
        ]
        mode, size, namesize = fields[1], fields[6], fields[11]
        name = raw[pos + 110 : pos + 110 + namesize - 1].decode("ascii")
        pad = (4 - ((110 + namesize) % 4)) % 4
        data_start = pos + 110 + namesize + pad
        out.append((name, mode, size))
        if name == "TRAILER!!!":
            return out
        pos = data_start + size + ((4 - (size % 4)) % 4)
    raise AssertionError("o arquivo cpio não tem trailer")


def test_cpio_archive_is_well_formed():
    """The kernel refuses an archive without a proper TRAILER!!! entry —
    that was a real boot failure (D26)."""
    busy = shutil.which("busybox")
    if busy is None:
        pytest.skip("busybox indisponível")
    raw = gzip.decompress(
        build_initramfs(b"AGENT", Path(busy).read_bytes(), [("virtio_vsock.ko", b"M")])
    )
    entries = _parse_cpio(raw)
    names = [name for name, _, _ in entries]
    assert names[-1] == "TRAILER!!!"  # the trailer closes the archive
    assert "init" in names and "agent" in names and "bin/busybox" in names
    assert "modules/virtio_vsock.ko" in names
    # The kernel does not create parent directories: they must be entries.
    dirs = [name for name, mode, _ in entries if (mode & 0o170000) == 0o040000]
    assert "bin" in dirs and "modules" in dirs


def test_cpio_trailer_has_the_right_name_size():
    busy = shutil.which("busybox")
    if busy is None:
        pytest.skip("busybox indisponível")
    raw = gzip.decompress(build_initramfs(b"AGENT", Path(busy).read_bytes()))
    # the last header must declare namesize=11 ("TRAILER!!!\0")
    idx = raw.rfind(b"070701")
    namesize = int(raw[idx + 6 + 11 * 8 : idx + 6 + 12 * 8], 16)
    assert namesize == len("TRAILER!!!") + 1


def test_initramfs_init_script_creates_the_guest_paths():
    busy = shutil.which("busybox")
    if busy is None:
        pytest.skip("busybox indisponível")
    raw = gzip.decompress(build_initramfs(b"AGENT", Path(busy).read_bytes()))
    body = _cpio_entry(raw, "init")
    assert b"exec /agent" in body
    assert b"/work" in body and b"/sandbox" in body


# --- the self-test ---------------------------------------------------------


def test_flag_parser():
    from sandboxlab.vm.selftest import _flag, _flags_match

    out = "A=1\nB=2\n"
    assert _flag(out, "A") == "1"
    assert _flag(out, "B") == "2"
    assert _flag(out, "C") is None
    assert _flags_match(out, ("A", "B"), "1") is False
    assert _flags_match(out, ("A",), "1") is True
    assert _flags_match(out, ("A", "C"), "1") is False


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc indisponível")
def test_probe_program_compiles(tmp_path):
    from sandboxlab.vm.selftest import MARKER, PROBE_C, build_probe

    assert "{{" not in PROBE_C and "}}" not in PROBE_C
    assert "static const size_t sizes[] = {0, 3, 55, 56, 63, 64, 119, 120};" in PROBE_C
    probe = build_probe(tmp_path)
    assert probe.is_file()
    assert probe.stat().st_mode & 0o111
    # Execution is reserved for the real microVM: the probe deliberately
    # attempts mount/setuid/vsock and must not run those attempts on the host.
    assert MARKER in probe.read_bytes().decode("latin1")


def test_selftest_result_lines():
    from sandboxlab.vm.selftest import Check, SelfTestResult

    result = SelfTestResult(checks=[Check("a", True), Check("b", False, "detalhe")])
    assert result.ok is False
    lines = result.lines()
    assert "[OK  ] a" in lines[0]
    assert "FALHA" in lines[1] and "detalhe" in lines[1]


def test_cli_selftest_reports_failure(tmp_path, monkeypatch):
    """`vm selftest` must exit 4 when a check fails (and not run a VM)."""
    from typer.testing import CliRunner

    import sandboxlab.cli.vm as cli_vm
    from sandboxlab.vm import selftest

    vm_root = tmp_path / "vm"
    (vm_root / "1.0").mkdir(parents=True)
    (vm_root / "1.0" / "image.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(cli_vm, "_prereqs", list)
    monkeypatch.setattr("sandboxlab.core.config.vm_dir", lambda: vm_root)
    monkeypatch.setattr(
        selftest,
        "run_selftest",
        lambda caps: selftest.SelfTestResult(
            checks=[selftest.Check("checagem", False, "motivo")]
        ),
    )
    result = CliRunner().invoke(cli_vm.vm_app, ["selftest"])
    assert result.exit_code == 4
    assert "FALHA" in result.output


def test_cli_selftest_without_image_exits_3(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    import sandboxlab.cli.vm as cli_vm

    monkeypatch.setattr(cli_vm, "_prereqs", list)
    monkeypatch.setattr("sandboxlab.core.config.vm_dir", lambda: tmp_path / "empty")
    result = CliRunner().invoke(cli_vm.vm_app, ["selftest", "--no-build"])
    assert result.exit_code == 3
