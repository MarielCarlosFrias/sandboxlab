"""Wire protocol between the host and the in-VM agent (spec §8.1.3).

The agent speaks JSON lines over virtio-vsock. In the legacy transports,
program/input bytes travel base64-encoded inside ONE JSON line. With 9p,
only argv and the explicitly mounted program path are encoded; file bytes
stay on the read-only host export and never cross vsock.

This module is the single source of truth for the host side. The guest side
is implemented in C (``vm/agent.c``); the two implementations are kept in
sync by ``tests/unit/test_vm_protocol.py``, which feeds a Python-built blob
to the compiled agent and compares the result.

Layout of the ``inputs_b64`` blob (little endian)::

    magic   4 bytes  b"SLIN"
    version 1 byte   0x01
    count   4 bytes  number of entries
    entry*:
        name_len 4 bytes
        size     8 bytes
        name     name_len bytes (UTF-8, no path separators)
        data     size bytes
"""

from __future__ import annotations

import base64
import struct
from collections.abc import Iterable, Sequence
from pathlib import Path

PROTOCOL_VERSION = 1

#: Maximum size of a single artifact (program or inputs set) in bytes.
MAX_TRANSFER_BYTES = 8 * 1024 * 1024

_INPUTS_MAGIC = b"SLIN"
_INPUTS_HEADER = struct.Struct("<4sBI")
_ENTRY_HEAD = struct.Struct("<IQ")

AGENT_PORT = 5252


class ProtocolError(ValueError):
    """The peer sent something the protocol does not allow."""


def pack_argv(argv: Sequence[str]) -> bytes:
    """NUL-packed argv (the agent splits it back)."""
    return "\0".join(argv).encode("utf-8")


def safe_member_name(name: str) -> str:
    """Return a file name that is safe to create inside the guest.

    Only the base name is kept: no directory separators, no ``..``, no
    empty name. The guest writes the file in the sandbox directory, so a
    crafted name must never escape it.
    """
    base = Path(name).name
    if not base or base in (".", "..") or "/" in base or "\\" in base:
        raise ProtocolError(f"Nome de ficheiro de entrada inseguro: {name!r}")
    if base != name:
        # Keep the original name only when it is already a bare file name.
        raise ProtocolError(
            f"O ficheiro de entrada tem de ser um nome simples (sem caminhos): {name!r}"
        )
    return base


def safe_guest_path(path: str) -> str:
    """Validate a clean absolute path used by the direct-mount protocol.

    Containment in an explicitly exported mount is enforced again by the C
    agent. Rejecting dot components, repeated separators and backslashes here
    keeps both implementations unambiguous and prevents lexical traversal.
    """
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path == "/"
        or path.endswith("/")
        or "\\" in path
        or any(ord(char) < 0x20 for char in path)
    ):
        raise ProtocolError(f"Caminho absoluto do guest inseguro: {path!r}")
    parts = path.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise ProtocolError(f"Caminho do guest contém traversal: {path!r}")
    return path


def pack_inputs(items: Iterable[tuple[str, bytes]]) -> bytes:
    """Build the ``inputs_b64`` blob for a set of (name, data) pairs."""
    entries = [(safe_member_name(name), data) for name, data in items]
    out = bytearray(_INPUTS_HEADER.pack(_INPUTS_MAGIC, PROTOCOL_VERSION, len(entries)))
    for name, data in entries:
        raw_name = name.encode("utf-8")
        out += _ENTRY_HEAD.pack(len(raw_name), len(data))
        out += raw_name + data
    return bytes(out)


def unpack_inputs(blob: bytes) -> list[tuple[str, bytes]]:
    """Parse an inputs blob. Pure; used by the tests and by the C cross-check."""
    if len(blob) < _INPUTS_HEADER.size:
        raise ProtocolError("Blob de entradas truncado")
    magic, version, count = _INPUTS_HEADER.unpack_from(blob, 0)
    if magic != _INPUTS_MAGIC:
        raise ProtocolError("Blob de entradas com assinatura inválida")
    if version != PROTOCOL_VERSION:
        raise ProtocolError(f"Versão de protocolo de entradas não suportada: {version}")
    offset = _INPUTS_HEADER.size
    out: list[tuple[str, bytes]] = []
    for _ in range(count):
        if offset + _ENTRY_HEAD.size > len(blob):
            raise ProtocolError("Blob de entradas truncado")
        name_len, size = _ENTRY_HEAD.unpack_from(blob, offset)
        offset += _ENTRY_HEAD.size
        end = offset + name_len + size
        if end > len(blob):
            raise ProtocolError("Blob de entradas truncado")
        name = blob[offset : offset + name_len].decode("utf-8")
        data = blob[offset + name_len : end]
        offset = end
        out.append((name, data))
    if offset != len(blob):
        raise ProtocolError("Blob de entradas com bytes a mais")
    return out


def encode_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode_b64(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=False)
    except (ValueError, TypeError) as exc:  # pragma: no cover - defensive
        raise ProtocolError(f"Base64 inválido: {exc}") from exc


def build_exec_message(
    argv: Sequence[str],
    program: bytes | None = None,
    inputs: Sequence[tuple[str, bytes]] = (),
    limits: dict | None = None,
    program_path: str | None = None,
) -> dict:
    """Build the JSON message that asks the agent to run a program.

    ``program`` is the program bytes (delivered over vsock). When it is
    ``None`` the agent must find the program on the read-only input disk.
    ``program_path`` instead selects direct execution from an explicit 9p
    mount; it is mutually exclusive with byte transfers and has no 8 MiB cap.
    """
    if program_path is not None:
        safe_guest_path(program_path)
        if program is not None or inputs:
            raise ProtocolError(
                "program_path (9p) não pode ser combinado com bytes por vsock."
            )
    message: dict = {
        "cmd": "exec",
        "argv_b64": encode_b64(pack_argv(argv)),
        "limits": limits or {},
    }
    if program_path is not None:
        message["program_path_b64"] = encode_b64(program_path.encode("utf-8"))
    if program is not None:
        if len(program) > MAX_TRANSFER_BYTES:
            raise ProtocolError(
                f"Programa com {len(program)} bytes excede o limite de "
                f"{MAX_TRANSFER_BYTES} bytes (sem mtools)."
            )
        message["program_b64"] = encode_b64(program)
    if inputs:
        blob = pack_inputs(inputs)
        if len(blob) > MAX_TRANSFER_BYTES:
            raise ProtocolError(
                f"Ficheiros de entrada com {len(blob)} bytes excedem o limite "
                f"de {MAX_TRANSFER_BYTES} bytes."
            )
        message["inputs_b64"] = encode_b64(blob)
    return message
