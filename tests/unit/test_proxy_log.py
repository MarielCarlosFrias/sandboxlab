"""End-to-end proxy-log isolation tests using loopback only."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from sandboxlab.backends.bwrap import BwrapBackend
from sandboxlab.core import runlog
from sandboxlab.core.models import (
    NetworkMode,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)
from sandboxlab.probe import get_capabilities
from sandboxlab.report import store


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"PROXY_TARGET_OK"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


_PAYLOAD = r"""
import socket

assert [name for _, name in socket.if_nameindex()] == ["lo"]
status = open("/proc/self/status").read()
for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    line = next(line for line in status.splitlines() if line.startswith(name + ":"))
    assert int(line.split()[1], 16) == 0, (name, line)

port = __TARGET_PORT__
try:
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        print("DIRECT_IP_NOT_BLOCKED")
except OSError:
    print("DIRECT_IP_BLOCKED")

try:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(1)
    udp.sendto(b"not-dns", ("192.0.2.1", 9))
    print("UDP_NOT_BLOCKED")
    udp.close()
except OSError:
    print("UDP_BLOCKED")

with socket.create_connection(("127.0.0.1", 18080), timeout=5) as proxy:
    request = (
        f"GET http://127.0.0.1:{port}/resource HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    proxy.sendall(request.encode("ascii"))
    response = b""
    while True:
        chunk = proxy.recv(4096)
        if not chunk:
            break
        response += chunk
    assert b"PROXY_TARGET_OK" in response, response
    print("PROXY_OK")
"""


@pytest.mark.needs_bwrap
@pytest.mark.needs_net_admin
def test_proxy_log_real_broker_report_and_no_direct_bypass(tmp_path, monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        runs = tmp_path / "runs"
        monkeypatch.setattr(store, "runs_dir", lambda: runs)
        monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
        program = tmp_path / "payload.py"
        program.write_text(
            _PAYLOAD.replace("__TARGET_PORT__", str(server.server_port)),
            encoding="utf-8",
        )
        req = RunRequest(binary=program, network=NetworkMode.PROXY_LOG, timeout_s=30)
        profile = Profile(name="build", network=NetworkMode.PROXY_LOG, timeout_s=30)
        report = Report(
            run_id="proxyReal1",
            started_at=datetime.now(UTC).isoformat(),
            request=ReportRequest(binary=str(program), args=[], profile="build"),
            isolation=ReportIsolation(level=1, backend="bwrap"),
        )
        result = BwrapBackend().execute(
            req,
            get_capabilities(refresh=True),
            profile,
            report,
            SimpleNamespace(
                staging_cache=False,
                use_overlay_for_bundles=False,
                max_output_bytes=100_000,
            ),
        )
        assert result.result.exit_code == 0, result.output.stderr
        assert "DIRECT_IP_BLOCKED" in result.output.stdout
        assert "UDP_BLOCKED" in result.output.stdout
        assert "DIRECT_IP_NOT_BLOCKED" not in result.output.stdout
        assert "UDP_NOT_BLOCKED" not in result.output.stdout
        assert "PROXY_OK" in result.output.stdout
        assert result.network.mode == NetworkMode.PROXY_LOG
        assert len(result.network.attempts) == 1
        attempt = result.network.attempts[0]
        assert attempt.destination == "127.0.0.1"
        assert attempt.port == server.server_port
        assert attempt.protocol == "http"
        assert attempt.bytes_received > 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.needs_bwrap
@pytest.mark.needs_net_admin
def test_proxy_log_real_connect_tunnel(tmp_path, monkeypatch):
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def echo_once():
        conn, _ = listener.accept()
        with conn:
            data = conn.recv(3)
            conn.sendall(data.upper())
        listener.close()

    thread = threading.Thread(target=echo_once, daemon=True)
    thread.start()
    payload = rf"""
import socket
with socket.create_connection(("127.0.0.1", 18080), timeout=5) as proxy:
    proxy.sendall(b"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\n")
    response = b""
    while b"\r\n\r\n" not in response:
        response += proxy.recv(4096)
    assert b"200 Connection Established" in response, response
    proxy.sendall(b"abc")
    assert proxy.recv(3) == b"ABC"
    print("TUNNEL_OK")
"""
    runs = tmp_path / "runs"
    monkeypatch.setattr(store, "runs_dir", lambda: runs)
    monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
    program = tmp_path / "connect_payload.py"
    program.write_text(payload, encoding="utf-8")
    req = RunRequest(binary=program, network=NetworkMode.PROXY_LOG, timeout_s=30)
    profile = Profile(name="build", network=NetworkMode.PROXY_LOG, timeout_s=30)
    report = Report(
        run_id="proxyConnect1",
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(binary=str(program), args=[], profile="build"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    result = BwrapBackend().execute(
        req,
        get_capabilities(refresh=True),
        profile,
        report,
        SimpleNamespace(
            staging_cache=False,
            use_overlay_for_bundles=False,
            max_output_bytes=100_000,
        ),
    )
    thread.join(timeout=5)
    assert result.result.exit_code == 0, result.output.stderr
    assert "TUNNEL_OK" in result.output.stdout
    assert len(result.network.attempts) == 1
    assert result.network.attempts[0].protocol == "connect"
    assert result.network.attempts[0].port == port
    assert result.network.attempts[0].bytes_sent == 3
    assert result.network.attempts[0].bytes_received == 3
