"""Unit tests for the host↔agent protocol (spec §8.1.3, D25).

The Python side (``sandboxlab.vm.protocol``) and the guest side
(``sandboxlab/vm/agent.c``) implement the same binary format. The
cross-implementation test below compiles the agent and asks it to parse a
blob built by Python — if the two implementations ever drift, it fails.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from sandboxlab.vm.protocol import (
    MAX_TRANSFER_BYTES,
    ProtocolError,
    build_exec_message,
    pack_argv,
    pack_inputs,
    safe_guest_path,
    safe_member_name,
    unpack_inputs,
)


def test_pack_unpack_roundtrip():
    blob = pack_inputs([("a.txt", b"ola"), ("b.bin", bytes(range(256)))])
    entries = unpack_inputs(blob)
    assert [name for name, _ in entries] == ["a.txt", "b.bin"]
    assert entries[0][1] == b"ola"
    assert entries[1][1] == bytes(range(256))


def test_pack_inputs_rejects_paths():
    for bad in ("../evil", "dir/file", "", "."):
        with pytest.raises(ProtocolError):
            pack_inputs([(bad, b"x")])


def test_safe_member_name_keeps_only_bare_names():
    assert safe_member_name("prog") == "prog"
    with pytest.raises(ProtocolError):
        safe_member_name("/etc/passwd")
    with pytest.raises(ProtocolError):
        safe_member_name("../x")


def test_unpack_rejects_corrupt_blobs():
    blob = pack_inputs([("a.txt", b"x")])
    with pytest.raises(ProtocolError):
        unpack_inputs(blob[:-1])
    with pytest.raises(ProtocolError):
        unpack_inputs(b"NOPE" + blob[4:])
    with pytest.raises(ProtocolError):
        unpack_inputs(blob + b"extra")


def test_pack_argv_nul_separated():
    assert pack_argv(["/sandbox/p", "a", "b"]) == b"/sandbox/p\0a\0b"


def test_exec_message_carries_program_and_inputs():
    msg = build_exec_message(
        ["/sandbox/p", "--x"],
        program=b"\x7fELF",
        inputs=[("in.txt", b"dados")],
        limits={"timeout_s": 5},
    )
    assert msg["cmd"] == "exec"
    assert msg["limits"]["timeout_s"] == 5
    assert "program_b64" in msg and "inputs_b64" in msg
    entries = unpack_inputs(__import__("base64").b64decode(msg["inputs_b64"]))
    assert entries == [("in.txt", b"dados")]


def test_exec_message_respects_the_transfer_cap():
    big = b"x" * (MAX_TRANSFER_BYTES + 1)
    with pytest.raises(ProtocolError):
        build_exec_message(["/sandbox/p"], program=big)
    with pytest.raises(ProtocolError):
        build_exec_message(["/sandbox/p"], inputs=[("big", big)])


def test_exec_message_without_program_uses_the_input_disk():
    msg = build_exec_message(["/sandbox/p"])
    assert "program_b64" not in msg
    assert "inputs_b64" not in msg


def test_exec_message_9p_carries_only_a_validated_path():
    msg = build_exec_message(
        ["/usr/bin/python3", "-B", "/sandbox/big.py"],
        program_path="/sandbox/big.py",
    )
    assert "program_b64" not in msg and "inputs_b64" not in msg
    assert __import__("base64").b64decode(msg["program_path_b64"]) == (
        b"/sandbox/big.py"
    )
    # No artifact bytes are read or capped in direct-mount mode.
    assert len(msg["argv_b64"]) < 1024


def test_exec_message_9p_rejects_mixed_transports_and_traversal():
    for bad in ("relative.py", "/sandbox/../etc/passwd", "/sandbox//x", "/etc/../x"):
        with pytest.raises(ProtocolError):
            build_exec_message(["/usr/bin/python3", bad], program_path=bad)
    with pytest.raises(ProtocolError, match="não pode ser combinado"):
        build_exec_message(["/sandbox/p"], program=b"x", program_path="/sandbox/p")
    with pytest.raises(ProtocolError, match="não pode ser combinado"):
        build_exec_message(
            ["/sandbox/p"], inputs=[("x", b"x")], program_path="/sandbox/p"
        )


def test_safe_guest_path_accepts_only_clean_absolute_paths():
    assert safe_guest_path("/bundle/bin/main.py") == "/bundle/bin/main.py"
    for bad in ("/", "/sandbox/", "/sandbox/./x", "/sandbox/..", "/sandbox/a\\b"):
        with pytest.raises(ProtocolError):
            safe_guest_path(bad)


# --- cross-implementation (Python ↔ C) ------------------------------------


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc indisponível")
def test_agent_c_parses_the_same_blob(tmp_path):
    """The compiled agent must parse exactly what Python builds."""
    from sandboxlab.vm import build as vm_build

    src = Path(vm_build.__file__).parent / "agent.c"
    agent = tmp_path / "agent"
    proc = subprocess.run(
        ["gcc", "-static", "-O2", "-o", str(agent), str(src)],
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode()[:300]

    items = [("alfa.txt", b"primeiro"), ("beta.bin", bytes(range(256)) * 4)]
    blob = pack_inputs(items)
    blob_file = tmp_path / "inputs.bin"
    blob_file.write_bytes(blob)

    run = subprocess.run(
        [str(agent), "--decode", str(blob_file)],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert run.returncode == 0, run.stderr.decode()[:300]
    lines = run.stdout.decode().splitlines()
    assert lines[0] == "count=2"
    assert lines[1] == f"alfa.txt\t{len(items[0][1])}"
    assert lines[2] == f"beta.bin\t{len(items[1][1])}"


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc indisponível")
def test_agent_rejects_a_corrupt_blob(tmp_path):
    from sandboxlab.vm import build as vm_build

    src = Path(vm_build.__file__).parent / "agent.c"
    agent = tmp_path / "agent"
    proc = subprocess.run(
        ["gcc", "-static", "-O2", "-o", str(agent), str(src)],
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode()[:300]

    blob_file = tmp_path / "inputs.bin"
    blob_file.write_bytes(b"XXXX" + b"\x01" + b"\x00" * 8)
    run = subprocess.run(
        [str(agent), "--decode", str(blob_file)],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert run.returncode != 0
