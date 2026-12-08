"""LOOPBACK: isolated netns, working 127.0.0.1, no payload capabilities."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from sandboxlab.backends import bwrap as bw
from sandboxlab.backends.base import RunContext
from sandboxlab.core.errors import InternalError
from sandboxlab.core.models import NetworkMode, Profile, RunRequest


def _ctx(tmp_path: Path) -> RunContext:
    sandbox = tmp_path / "input"
    work = tmp_path / "work"
    sandbox.mkdir(exist_ok=True)
    work.mkdir(exist_ok=True)
    return RunContext(
        run_id="loopback",
        workdir=tmp_path,
        sandbox_dir=sandbox,
        writable_dir=work,
    )


def _req(tmp_path: Path) -> RunRequest:
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF-fake")
    return RunRequest(binary=binary, network=NetworkMode.LOOPBACK)


def _command(tmp_path: Path) -> tuple[list[str], RunContext]:
    ctx = _ctx(tmp_path)
    ctx.extra["program_argv"] = ["/sandbox/prog"]
    cmd = bw.build_bwrap_command(
        _req(tmp_path),
        ctx,
        Profile(name="custom", network=NetworkMode.LOOPBACK),
        None,
    )
    return cmd, ctx


@pytest.fixture
def tools_in_minimal_root(monkeypatch):
    monkeypatch.setattr(
        bw,
        "_loopback_tools",
        lambda: ("/bin/sh", "/usr/bin/ip", "/usr/bin/unshare", "/usr/bin/setpriv"),
    )


def test_loopback_command_uses_private_netns_and_fixed_launcher(
    tmp_path, tools_in_minimal_root
):
    cmd, _ = _command(tmp_path)

    assert "--unshare-net" in cmd
    assert "--share-net" not in cmd
    cap_drop = cmd.index("--cap-drop")
    cap_adds = [i for i, value in enumerate(cmd) if value == "--cap-add"]
    assert cap_drop < min(cap_adds)
    assert [cmd[i + 1] for i in cap_adds] == [
        "CAP_NET_ADMIN",
        "CAP_SYS_ADMIN",
        "CAP_SETPCAP",
    ]

    launcher = cmd[cmd.index("--") + 1 :]
    assert launcher[:9] == [
        "/usr/bin/unshare",
        "--net",
        "--",
        "/bin/sh",
        "-c",
        bw._LOOPBACK_SETUP,
        "sandboxlab-loopback",
        "/usr/bin/ip",
        "/usr/bin/setpriv",
    ]
    assert launcher[9] == "prlimit"
    assert launcher[-1] == "/sandbox/prog"


def test_loopback_shell_never_interpolates_payload_arguments(
    tmp_path, tools_in_minimal_root
):
    hostile = '; touch /work/injected; printf "$1" #'
    ctx = _ctx(tmp_path)
    ctx.extra["program_argv"] = ["/sandbox/prog", hostile, "normal arg"]
    cmd = bw.build_bwrap_command(
        _req(tmp_path),
        ctx,
        Profile(name="custom", network=NetworkMode.LOOPBACK),
        None,
    )

    assert cmd[-2:] == [hostile, "normal arg"]
    assert cmd.count(hostile) == 1
    assert hostile not in bw._LOOPBACK_SETUP
    assert 'exec "$setpriv"' in bw._LOOPBACK_SETUP
    assert '-- "$@"' in bw._LOOPBACK_SETUP


@pytest.mark.parametrize("missing", ["sh", "ip", "unshare", "setpriv"])
def test_loopback_missing_minimal_root_tool_fails_closed(
    tmp_path, monkeypatch, missing
):
    real_resolve = bw._minimal_root_executable

    def resolve_without_tool(*candidates: str) -> str | None:
        if any(Path(candidate).name == missing for candidate in candidates):
            return None
        return real_resolve(*candidates)

    monkeypatch.setattr(bw, "_minimal_root_executable", resolve_without_tool)
    with pytest.raises(InternalError, match=missing) as exc_info:
        _command(tmp_path)
    assert "Recuso executar" in exc_info.value.message


_LOOPBACK_PROBE = r"""
import socket
from pathlib import Path

status = Path("/proc/self/status").read_text()
capabilities = {
    line.split(":", 1)[0]: int(line.split(":", 1)[1].strip(), 16)
    for line in status.splitlines()
    if line.startswith("Cap")
}
for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    assert capabilities[name] == 0, (name, capabilities[name])

assert [name for _index, name in socket.if_nameindex()] == ["lo"]
proc_interfaces = {
    line.split(":", 1)[0].strip()
    for line in Path("/proc/net/dev").read_text().splitlines()
    if ":" in line
}
assert proc_interfaces == {"lo"}, proc_interfaces

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.settimeout(3)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(server.getsockname())
        accepted, peer = server.accept()
        with accepted:
            accepted.settimeout(3)
            assert peer[0] == "127.0.0.1"
            client.sendall(b"loopback")
            assert accepted.recv(8) == b"loopback"
print("LOOPBACK_OK")
"""


@pytest.mark.needs_bwrap
@pytest.mark.needs_net_admin
def test_loopback_real_bind_connect_interfaces_and_capabilities(tmp_path):
    """Only local sockets are opened; this test never attempts external traffic."""
    private = bw._unprivileged_bwrap_copy(tmp_path)
    if private is None:
        pytest.skip("não foi possível criar bwrap privado não-setuid")
    ctx = _ctx(tmp_path)
    ctx.extra["bwrap_bin"] = private
    ctx.extra["program_argv"] = ["/usr/bin/python3", "-c", _LOOPBACK_PROBE]
    try:
        cmd = bw.build_bwrap_command(
            _req(tmp_path),
            ctx,
            Profile(name="custom", network=NetworkMode.LOOPBACK),
            None,
        )
    except InternalError as exc:
        if "faltam executáveis no root mínimo" in exc.message:
            pytest.skip(exc.message)
        raise

    completed = subprocess.run(cmd, capture_output=True, timeout=20, check=False)
    stderr = completed.stderr.decode("utf-8", errors="replace")
    if "No permissions to create new namespace" in stderr:
        pytest.skip("o ambiente não permite user namespaces não privilegiados")
    assert completed.returncode == 0, stderr
    assert "LOOPBACK_OK" in completed.stdout.decode("utf-8", errors="replace")
