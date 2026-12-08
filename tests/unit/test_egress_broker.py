"""Local-only tests for the policy-controlled egress broker."""

from __future__ import annotations

import asyncio

import pytest

from sandboxlab.egress import EgressBroker, EgressPolicy


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=10))


async def _close(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


@pytest.mark.needs_net_admin
def test_plain_http_is_forwarded_and_measured():
    async def scenario():
        seen = []

        async def target_handler(reader, writer):
            seen.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
            )
            await writer.drain()
            await _close(writer)

        target = await asyncio.start_server(target_handler, "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        events = []
        broker = EgressBroker(on_event=events.append)
        await broker.start()
        reader, writer = await asyncio.open_connection(broker.host, broker.port)
        writer.write(
            f"GET http://127.0.0.1:{port}/hello HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nProxy-Authorization: secret\r\n\r\n".encode()
        )
        response = await reader.read()
        await _close(writer)
        await broker.close()
        target.close()
        await target.wait_closed()
        return response, seen, events

    response, seen, events = run(scenario())
    assert b"200 OK" in response and response.endswith(b"hello")
    assert seen[0].startswith(b"GET /hello HTTP/1.1")
    assert b"Proxy-Authorization" not in seen[0]
    assert len(events) == 1
    assert events[0].destination == "127.0.0.1"
    assert events[0].outcome == "ok"
    assert events[0].bytes_received >= 5


def test_connect_tunnels_bytes_without_tls_interception():
    async def scenario():
        async def echo(reader, writer):
            data = await reader.readexactly(3)
            writer.write(data.upper())
            await writer.drain()
            await _close(writer)

        target = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        events = []
        broker = EgressBroker(on_event=events.append)
        await broker.start()
        reader, writer = await asyncio.open_connection(broker.host, broker.port)
        writer.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        headers = await reader.readuntil(b"\r\n\r\n")
        writer.write(b"abc")
        await writer.drain()
        response = await reader.readexactly(3)
        await _close(writer)
        await broker.close()
        target.close()
        await target.wait_closed()
        return headers, response, events

    headers, response, events = run(scenario())
    assert b"200 Connection Established" in headers
    assert response == b"ABC"
    assert events[0].protocol == "connect"
    assert events[0].bytes_sent == 3
    assert events[0].bytes_received == 3


def test_denied_destination_never_reaches_target():
    async def scenario():
        events = []
        broker = EgressBroker(
            EgressPolicy(denied_hosts=frozenset({"blocked.test"})),
            on_event=events.append,
        )
        await broker.start()
        reader, writer = await asyncio.open_connection(broker.host, broker.port)
        writer.write(b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        response = await reader.read()
        await _close(writer)
        await broker.close()
        return response, events

    response, events = run(scenario())
    assert b"403 Forbidden" in response
    assert events[0].outcome == "denied"
    assert events[0].destination == "blocked.test"


def test_allowed_network_is_checked_against_resolved_peer():
    async def scenario():
        async def accept_and_close(_reader, writer):
            await _close(writer)
            await writer.wait_closed()

        target = await asyncio.start_server(accept_and_close, "127.0.0.1", 0)
        port = target.sockets[0].getsockname()[1]
        events = []
        broker = EgressBroker(
            EgressPolicy(allowed_networks=("192.0.2.0/24",)),
            on_event=events.append,
        )
        await broker.start()
        reader, writer = await asyncio.open_connection(broker.host, broker.port)
        writer.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        response = await reader.read()
        await _close(writer)
        await broker.close()
        target.close()
        await target.wait_closed()
        return response, events

    response, events = run(scenario())
    assert b"403 Forbidden" in response
    assert events[0].outcome == "denied"


def test_oversized_headers_are_rejected():
    async def scenario():
        events = []
        broker = EgressBroker(
            EgressPolicy(max_header_bytes=128), on_event=events.append
        )
        await broker.start()
        reader, writer = await asyncio.open_connection(broker.host, broker.port)
        writer.write(
            b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Large: "
            + b"x" * 500
            + b"\r\n\r\n"
        )
        response = await reader.read()
        await _close(writer)
        await broker.close()
        return response, events

    response, events = run(scenario())
    assert b"400 Bad Request" in response
    assert events[0].outcome == "invalid"


def test_unix_socket_is_accepted_and_removed(tmp_path):
    socket_path = tmp_path / "egress.sock"

    async def scenario():
        broker = EgressBroker(unix_path=socket_path)
        await broker.start()
        _reader, writer = await asyncio.open_unix_connection(str(socket_path))
        writer.write(b"CONNECT denied.test:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        await _close(writer)
        await broker.close()

    run(scenario())
    assert not socket_path.exists()
