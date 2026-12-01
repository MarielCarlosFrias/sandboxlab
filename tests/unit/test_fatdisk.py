"""Pure-Python FAT16 input disk for the microVM (no mtools needed)."""

import pytest

from sandboxlab.vm.fatdisk import (
    MAX_IMAGE_BYTES,
    FatDiskError,
    build_fat_image,
    read_fat_root,
)


def test_round_trip_preserves_contents_and_83_names(tmp_path):
    img = tmp_path / "inputs.vfat"
    files = [
        ("hello.py", b"print('ola')"),
        ("data.bin", b"x" * 100_000),
        ("MEU FICHEIRO.TXT", b"abc"),
    ]
    build_fat_image(files, img)
    back = read_fat_root(img)
    assert back["HELLO.PY"] == files[0][1]
    assert back["DATA.BIN"] == files[1][1]
    assert back["MEU_FICH.TXT"] == files[2][1]
    assert img.stat().st_size >= 8 * 1024 * 1024


def test_deterministic_image_for_same_inputs(tmp_path):
    files = [("a.txt", b"same"), ("b.txt", b"bytes")]
    one = tmp_path / "one.vfat"
    two = tmp_path / "two.vfat"
    build_fat_image(files, one)
    build_fat_image(files, two)
    assert one.read_bytes() == two.read_bytes()


def test_invalid_names_and_empty_input_fail_closed(tmp_path):
    with pytest.raises(FatDiskError):
        build_fat_image([], tmp_path / "x.vfat")
    with pytest.raises(FatDiskError):
        build_fat_image([("a/b", b"x")], tmp_path / "x.vfat")
    with pytest.raises(FatDiskError):
        build_fat_image([("..", b"x")], tmp_path / "x.vfat")


def test_oversized_inputs_are_rejected(tmp_path):
    with pytest.raises(FatDiskError):
        build_fat_image(
            [("big.bin", b"\0" * (MAX_IMAGE_BYTES + 1))], tmp_path / "x.vfat"
        )


def test_large_file_spans_fat_chain(tmp_path):
    img = tmp_path / "big.vfat"
    payload = bytes(range(256)) * 4096  # 1 MiB, several clusters
    build_fat_image([("big.bin", payload)], img)
    assert read_fat_root(img)["BIG.BIN"] == payload


def test_qemu_input_disk_uses_pure_python_writer(tmp_path):
    from sandboxlab.backends import qemu_vm
    from sandboxlab.core.models import RunRequest
    from sandboxlab.vm.fatdisk import read_fat_root

    program = tmp_path / "prog"
    program.write_bytes(b"\x7fELF" + b"\0" * 100)
    extra = tmp_path / "dados.txt"
    extra.write_text("conteudo", encoding="utf-8")
    req = RunRequest(binary=program, input_files=[extra])

    backend = qemu_vm.QemuVmBackend()
    disk = backend._build_input_disk(req, tmp_path / "work")
    assert disk is not None and disk.name == "inputs.vfat"
    back = read_fat_root(disk)
    assert back["PROG"] == program.read_bytes()
    assert back["DADOS.TXT"] == b"conteudo"
