"""Trusted loopback TCP to bind-mounted Unix-socket relay.

Runs inside the isolated network namespace. It intentionally has no output
protocol of its own: HTTP proxy traffic is forwarded byte-for-byte to the
external EgressBroker, which applies policy and accounting.
"""

from __future__ import annotations

import argparse
import socket
import threading
from pathlib import Path

_MAX_CLIENTS = 64
_IO_TIMEOUT_S = 30.0


def _relay(source: socket.socket, destination: socket.socket) -> None:
    try:
        while True:
            data = source.recv(65536)
            if not data:
                try:
                    destination.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            destination.sendall(data)
    except (OSError, TimeoutError):
        return
    finally:
        for sock in (source, destination):
            try:
                sock.close()
            except OSError:
                pass


def _accept_client(listener: socket.socket, unix_path: str) -> None:
    try:
        client, _ = listener.accept()
    except OSError:
        return
    try:
        client.settimeout(_IO_TIMEOUT_S)
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.settimeout(_IO_TIMEOUT_S)
        upstream.connect(unix_path)
    except (OSError, TimeoutError):
        client.close()
        return
    threading.Thread(
        target=_relay,
        args=(upstream, client),
        daemon=True,
    ).start()
    _relay(client, upstream)


def serve(listen_host: str, port: int, unix_path: str, ready_path: Path) -> int:
    """Listen for proxy clients until terminated; never use host networking."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((listen_host, port))
        listener.listen(_MAX_CLIENTS)
        ready_path.write_text("ready\n", encoding="ascii")
        while True:
            _accept_client(listener, unix_path)


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--listen", default="127.0.0.1:18080")
    parser.add_argument("--socket", required=True)
    parser.add_argument("--ready", required=True)
    args = parser.parse_args()
    host, separator, raw_port = args.listen.rpartition(":")
    if not separator or not host or not raw_port.isdigit():
        raise SystemExit(2)
    return serve(host, int(raw_port), args.socket, Path(args.ready))


if __name__ == "__main__":
    raise SystemExit(main())
