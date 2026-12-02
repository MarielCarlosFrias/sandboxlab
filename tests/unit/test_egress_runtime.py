"""Tests for the loopback bridge script and the egress runtime lifecycle.

The bridge is the only component that sits on the sandbox side of the network
boundary, so it is exercised with real sockets instead of mocks.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from sandboxlab.egress import client_bridge
from sandboxlab.egress import runtime as egress_runtime

BRIDGE = Path(client_bridge.__file__)


def _echo_unix_server(path: Path) -> tuple[socket.socket, threading.Thread]:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(4)

    def serve() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, thread


def _tcp_listener() -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    return listener


def test_accept_client_relays_both_directions(tmp_path):
    echo, _thread = _echo_unix_server(tmp_path / "upstream.sock")
    listener = _tcp_listener()
    port = listener.getsockname()[1]
    worker = threading.Thread(
        target=client_bridge._accept_client,
        args=(listener, str(tmp_path / "upstream.sock")),
        daemon=True,
    )
    worker.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.settimeout(5)
            client.sendall(b"GET / HTTP/1.1\r\n\r\n")
            assert client.recv(4096) == b"GET / HTTP/1.1\r\n\r\n"
    finally:
        listener.close()
        echo.close()
        worker.join(timeout=5)
    assert not worker.is_alive()


def test_accept_client_without_upstream_closes_client(tmp_path):
    listener = _tcp_listener()
    port = listener.getsockname()[1]
    worker = threading.Thread(
        target=client_bridge._accept_client,
        args=(listener, str(tmp_path / "missing.sock")),
        daemon=True,
    )
    worker.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.settimeout(5)
            assert client.recv(4096) == b""
    finally:
        listener.close()
        worker.join(timeout=5)
    assert not worker.is_alive()


def test_accept_client_survives_closed_listener(tmp_path):
    listener = _tcp_listener()
    listener.close()
    client_bridge._accept_client(listener, str(tmp_path / "upstream.sock"))


def test_bridge_process_forwards_traffic(tmp_path):
    echo, thread = _echo_unix_server(tmp_path / "upstream.sock")
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    ready = tmp_path / "ready"
    process = subprocess.Popen(
        [
            sys.executable,
            str(BRIDGE),
            "--listen",
            f"127.0.0.1:{port}",
            "--socket",
            str(tmp_path / "upstream.sock"),
            "--ready",
            str(ready),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 10
        while not ready.exists():
            assert process.poll() is None, process.stderr.read()
            assert time.monotonic() < deadline, "bridge never become ready"
            time.sleep(0.02)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.settimeout(5)
            client.sendall(b"ping")
            assert client.recv(4096) == b"ping"
    finally:
        process.terminate()
        process.wait(timeout=10)
        echo.close()
        thread.join(timeout=5)
    assert process.returncode is not None


def test_bridge_rejects_invalid_listen_address(tmp_path):
    completed = subprocess.run(
        [
            sys.executable,
            str(BRIDGE),
            "--listen",
            "127.0.0.1",
            "--socket",
            str(tmp_path / "upstream.sock"),
            "--ready",
            str(tmp_path / "ready"),
        ],
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 2
    assert not (tmp_path / "ready").exists()


def test_bridge_requires_socket_argument(tmp_path):
    completed = subprocess.run(
        [sys.executable, str(BRIDGE), "--listen", "127.0.0.1:18080"],
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert completed.returncode != 0
    assert b"required" in completed.stderr.lower()


def test_runtime_lifecycle_creates_and_removes_socket(tmp_path):
    runtime = egress_runtime.EgressRuntime(tmp_path)
    try:
        assert runtime.start() is runtime
        assert runtime.socket_path.exists()
        assert runtime.events() == []
        assert runtime.start() is runtime
    finally:
        runtime.close()
    assert runtime._thread is None
    runtime.close()


def test_runtime_context_manager(tmp_path):
    with egress_runtime.EgressRuntime(tmp_path) as runtime:
        assert runtime.socket_path.exists()
    assert runtime._thread is None


def test_runtime_bridge_path_points_at_existing_script(tmp_path):
    runtime = egress_runtime.EgressRuntime(tmp_path)
    assert runtime.bridge_path.is_file()
    assert runtime.bridge_path.name == "client_bridge.py"
