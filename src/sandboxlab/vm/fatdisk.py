"""Pure-Python read-only FAT16 image writer for the microVM input disk.

No mtools/dosfstools dependency: the guest mounts /dev/vda as vfat read-only
at /inputs (vm/init.c), so a correct FAT16 image is all that is needed. The
image is deterministic for the same inputs (fixed timestamps, fixed volume id)
and fail-closed: invalid names, duplicates and oversized inputs are rejected.
"""

from __future__ import annotations

from pathlib import Path

SECTOR = 512
MIN_IMAGE_BYTES = 8 * 1024 * 1024
MAX_IMAGE_BYTES = 4095 * 1024 * 1024  # FAT16 with 64 KiB clusters
ROOT_ENTRIES = 512

_INVALID_83 = set('<>:"/\\|?*. ')


class FatDiskError(ValueError):
    """Invalid input for the FAT image (fail closed, exit 2 upstream)."""


def _sanitize_83(name: str, used: set) -> bytes:
    """Map a filename to a unique uppercase 8.3 short name (11 bytes)."""
    base, dot, ext = name.rpartition(".")
    if not dot:
        base, ext = name, ""

    def clean(text: str) -> str:
        return "".join(
            "_" if c in _INVALID_83 or ord(c) < 32 else c.upper() for c in text
        )

    base = clean(base) or "FILE"
    ext = clean(ext)
    counter = 1
    while True:
        if counter == 1:
            short_base = base[:8]
        else:
            suffix = f"~{counter}"
            short_base = base[: 8 - len(suffix)] + suffix
        text = short_base.ljust(8) + ext.ljust(3)[:3]
        if text not in used:
            used.add(text)
            return short_base.ljust(8).encode("ascii") + ext.ljust(3)[:3].encode(
                "ascii"
            )
        counter += 1
        if counter > 99:
            raise FatDiskError("Não consigo gerar nome 8.3 único para " + repr(name))


def _choose_geometry(total_sectors: int):
    """(sectors_per_cluster, sectors_per_fat) for a FAT16 volume."""
    spc = 1
    while spc < 128 and (total_sectors // spc) > 65524:
        spc *= 2
    spf = 1
    while True:
        root_sectors = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
        data_start = 1 + 2 * spf + root_sectors
        clusters = (total_sectors - data_start) // spc
        needed = (clusters + 2) * 2
        new_spf = (needed + SECTOR - 1) // SECTOR
        if new_spf == spf:
            return spc, spf
        spf = new_spf


def build_fat_image(files: list, image_path) -> Path:
    """Write a deterministic FAT16 image with `files` at the root."""
    if not files:
        raise FatDiskError("O disco de entradas precisa de pelo menos um ficheiro.")
    total = sum(len(data) for _name, data in files)
    if total > MAX_IMAGE_BYTES:
        raise FatDiskError("Entradas demasiado grandes para VFAT16.")
    size_bytes = max(MIN_IMAGE_BYTES, ((total + SECTOR - 1) // SECTOR) * SECTOR)
    while size_bytes <= MAX_IMAGE_BYTES:
        total_sectors = size_bytes // SECTOR
        spc, spf = _choose_geometry(total_sectors)
        root_sectors = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
        data_start = 1 + 2 * spf + root_sectors
        clusters = (total_sectors - data_start) // spc
        needed = sum(
            max(1, (len(d) + spc * SECTOR - 1) // (spc * SECTOR)) for _n, d in files
        )
        if needed <= clusters:
            break
        size_bytes += MIN_IMAGE_BYTES
    else:
        raise FatDiskError("Não consegui dimensionar o disco VFAT16.")
    return _write_image(files, image_path, size_bytes, spc, spf, total_sectors)


def _write_image(files, image_path, size_bytes, spc, spf, total_sectors):
    import struct as _s

    boot = bytearray(SECTOR)
    boot[0:3] = bytes([0xEB, 0x3C, 0x90])
    boot[3:11] = b"SBXLAB01"
    _s.pack_into("<H", boot, 11, SECTOR)
    boot[13] = spc
    _s.pack_into("<H", boot, 14, 1)
    boot[16] = 2
    _s.pack_into("<H", boot, 17, ROOT_ENTRIES)
    total16 = total_sectors if total_sectors < 0x10000 else 0
    _s.pack_into("<H", boot, 19, total16)
    boot[21] = 0xF8
    _s.pack_into("<H", boot, 22, spf)
    _s.pack_into("<H", boot, 24, 63)
    _s.pack_into("<H", boot, 26, 255)
    _s.pack_into("<I", boot, 32, 0 if total16 else total_sectors)
    boot[36] = 0x80
    boot[38] = 0x29
    _s.pack_into("<I", boot, 39, 0x51A6B2C3)
    boot[43:54] = b"SANDBOXLAB "
    boot[54:62] = b"FAT16   "
    boot[510:512] = bytes([0x55, 0xAA])
    return _write_image_2(files, image_path, size_bytes, spc, spf, boot)


def _write_image_2(files, image_path, size_bytes, spc, spf, boot):
    import struct as _s

    root_sectors = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
    fat_entries = [0xFFF8, 0xFFFF]
    used_names = set()
    root_entries = []
    data = bytearray()
    cluster_size = spc * SECTOR
    for name, content in files:
        if not name or "/" in name or chr(92) in name or name in (".", ".."):
            raise FatDiskError("Nome inválido para o disco: " + repr(name))
        if len(content) > 0xFFFFFFFF:
            raise FatDiskError("Ficheiro demasiado grande: " + name)
        short = _sanitize_83(name, used_names)
        first_cluster = len(fat_entries)
        nclusters = max(1, (len(content) + cluster_size - 1) // cluster_size)
        for i in range(nclusters):
            nxt = first_cluster + i + 1 if i < nclusters - 1 else 0xFFFF
            fat_entries.append(nxt)
        entry = bytearray(32)
        entry[0:11] = short
        entry[11] = 0x20
        _s.pack_into("<H", entry, 26, first_cluster)
        _s.pack_into("<I", entry, 28, len(content))
        root_entries.append(bytes(entry))
        data += content + bytes(nclusters * cluster_size - len(content))
    if len(root_entries) > ROOT_ENTRIES:
        raise FatDiskError("Demasiados ficheiros para o diretório raiz.")
    fat = bytearray(spf * SECTOR)
    for i, value in enumerate(fat_entries):
        _s.pack_into("<H", fat, i * 2, value)
    root = bytearray(root_sectors * SECTOR)
    for i, entry in enumerate(root_entries):
        root[i * 32 : (i + 1) * 32] = entry
    image_path = Path(image_path)
    with image_path.open("wb") as fh:
        fh.write(boot)
        fh.write(fat)
        fh.write(fat)
        fh.write(root)
        fh.write(data)
        if fh.tell() < size_bytes:
            fh.truncate(size_bytes)
    return image_path


def read_fat_root(image_path) -> dict:
    """Minimal reader used by tests: parse BPB, root dir and FAT chains."""
    import struct as _s

    blob = Path(image_path).read_bytes()
    if len(blob) < SECTOR or blob[510:512] != bytes([0x55, 0xAA]):
        raise FatDiskError("assinatura de boot ausente")
    bps = _s.unpack_from("<H", blob, 11)[0]
    spc = blob[13]
    reserved = _s.unpack_from("<H", blob, 14)[0]
    nfats = blob[16]
    root_entries = _s.unpack_from("<H", blob, 17)[0]
    spf = _s.unpack_from("<H", blob, 22)[0]
    if bps != SECTOR or not spc or not nfats or not spf:
        raise FatDiskError("BPB inválido")
    root_sectors = (root_entries * 32 + SECTOR - 1) // SECTOR
    fat_offset = reserved * SECTOR
    root_offset = (reserved + nfats * spf) * SECTOR
    data_offset = root_offset + root_sectors * SECTOR

    def fat_entry(n):
        return _s.unpack_from("<H", blob, fat_offset + n * 2)[0]

    files = {}
    for i in range(root_entries):
        entry = blob[root_offset + i * 32 : root_offset + (i + 1) * 32]
        if entry[0] in (0x00, 0xE5):
            continue
        short = entry[0:11].decode("ascii")
        name = short[:8].rstrip()
        if short[8:11].strip():
            name += "." + short[8:11].rstrip()
        first = _s.unpack_from("<H", entry, 26)[0]
        size = _s.unpack_from("<I", entry, 28)[0]
        chain = []
        cluster = first
        while 2 <= cluster < 0xFFF8:
            chain.append(cluster)
            cluster = fat_entry(cluster)
        content = b"".join(
            blob[
                data_offset + (c - 2) * spc * SECTOR : data_offset
                + (c - 1) * spc * SECTOR
            ]
            for c in chain
        )[:size]
        files[name] = content
    return files
