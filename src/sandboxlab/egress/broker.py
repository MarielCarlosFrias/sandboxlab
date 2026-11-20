"""Policy-controlled HTTP/CONNECT egress broker.

HTTP_PROXY alone is not a sandbox. The payload must remain in an isolated
network namespace and receive access only to this broker's Unix socket.
"""

from __future__ import annotations

import asyncio
import ipaddress
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit


@dataclass(frozen=True)
class EgressPolicy:
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    denied_hosts: frozenset[str] = field(default_factory=frozenset)
    allowed_networks: tuple[str, ...] = ()
    max_connections: int = 64
    max_header_bytes: int = 16_384
    max_bytes_per_connection: int = 16 * 1024 * 1024
    idle_timeout_s: float = 30.0


@dataclass(frozen=True)
class EgressEvent:
    destination: str
    port: int
    protocol: str
    bytes_sent: int = 0
    bytes_received: int = 0
    outcome: str = "ok"
    truncated: bool = False


@dataclass(frozen=True)
class _Request:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    prefix: bytes


class EgressBroker:
    """Async broker with bounded connections and structured completion events."""

    def __init__(
        self,
        policy: EgressPolicy | None = None,
        *,
        on_event: Callable[[EgressEvent], Any] | None = None,
        unix_path: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.policy = policy or EgressPolicy()
        self.on_event = on_event
        self.unix_path = unix_path
        self.host = host
        self.port = port
        self._server: asyncio.AbstractServer | None = None
        self._active = 0
        self._closed = False
        self._handlers: set[asyncio.Task] = set()

    @property
    def endpoint(self) -> str:
        if self.unix_path is not None:
            return str(self.unix_path)
        assert self._server is not None
        host, port = self._server.sockets[0].getsockname()[:2]
        return f"{host}:{port}"

    async def start(self) -> EgressBroker:
        if self._server is not None:
            return self
        if self.unix_path is not None:
            self.unix_path.parent.mkdir(parents=True, exist_ok=True)
            if self.unix_path.exists():
                if not stat.S_ISSOCK(self.unix_path.stat().st_mode):
                    raise RuntimeError(
                        f"Recuso substituir um objeto que não é socket: {self.unix_path}"
                    )
                self.unix_path.unlink()
            self._server = await asyncio.start_unix_server(
                self._handle, path=str(self.unix_path)
            )
        else:
            self._server = await asyncio.start_server(
                self._handle, self.host, self.port
            )
            self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def close(self) -> None:
        self._closed = True
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if (
            self.unix_path is not None
            and self.unix_path.exists()
            and stat.S_ISSOCK(self.unix_path.stat().st_mode)
        ):
            self.unix_path.unlink()
        current = asyncio.current_task()
        handlers = [task for task in self._handlers if task is not current]
        for task in handlers:
            task.cancel()
        if handlers:
            await asyncio.gather(*handlers, return_exceptions=True)

    async def __aenter__(self) -> Self:
        return await self.start()

    async def __aexit__(self, *_args: object) -> None:
        await self.close()

    @staticmethod
    def _matches(host: str, patterns: frozenset[str]) -> bool:
        host = host.lower().rstrip(".")
        for pattern in patterns:
            pattern = pattern.lower().rstrip(".")
            if pattern.startswith(".") and host.endswith(pattern):
                return True
            if host == pattern or host.endswith("." + pattern):
                return True
        return False

    def _permitted(self, host: str, peer: str | None) -> bool:
        if self._matches(host, self.policy.denied_hosts):
            return False
        if self.policy.allowed_hosts and not self._matches(
            host, self.policy.allowed_hosts
        ):
            return False
        if self.policy.allowed_networks and peer is not None:
            address = ipaddress.ip_address(peer)
            return any(
                address in ipaddress.ip_network(network, strict=False)
                for network in self.policy.allowed_networks
            )
        return True

    async def _read_request(self, reader: asyncio.StreamReader) -> _Request:
        buffer = bytearray()
        delimiter = b"\r\n\r\n"
        while delimiter not in buffer:
            if len(buffer) > self.policy.max_header_bytes:
                raise ValueError("cabeçalho HTTP demasiado grande")
            chunk = await asyncio.wait_for(
                reader.read(4096), self.policy.idle_timeout_s
            )
            if not chunk:
                raise ValueError("pedido HTTP truncado")
            buffer.extend(chunk)
        raw, prefix = bytes(buffer).split(delimiter, 1)
        if len(raw) > self.policy.max_header_bytes:
            raise ValueError("cabeçalho HTTP demasiado grande")
        lines = raw.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[0].isupper():
            raise ValueError("linha inicial HTTP inválida")
        method, target, version = parts
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError("versão HTTP não suportada")
        headers = []
        for line in lines[1:]:
            if not line or ":" not in line:
                raise ValueError("cabeçalho HTTP inválido")
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
        return _Request(method, target, version, headers, prefix)

    @staticmethod
    def _host_port(value: str, default_port: int) -> tuple[str, int]:
        parsed = urlsplit("//" + value)
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("destino inválido")
        try:
            port = parsed.port or default_port
        except ValueError as exc:
            raise ValueError("porto inválido") from exc
        if not 1 <= port <= 65535:
            raise ValueError("porto inválido")
        return parsed.hostname, port

    def _destination(self, request: _Request) -> tuple[str, int, str]:
        if request.method == "CONNECT":
            host, port = self._host_port(request.target, 443)
            return host, port, "connect"
        parsed = urlsplit(request.target)
        if parsed.scheme and parsed.scheme != "http":
            raise ValueError("apenas HTTP absoluto ou CONNECT é aceite")
        if parsed.hostname:
            host, port = self._host_port(parsed.netloc.rsplit("@", 1)[-1], 80)
        else:
            host_header = next(
                (value for name, value in request.headers if name.lower() == "host"),
                None,
            )
            if not host_header:
                raise ValueError("falta o cabeçalho Host")
            host, port = self._host_port(host_header, 80)
        return host, port, "http"

    @staticmethod
    async def _reject(writer: asyncio.StreamWriter, status: str) -> None:
        writer.write(
            f"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode(
                "ascii"
            )
        )
        await writer.drain()

    async def _copy(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        upstream: bool,
        counters: dict[str, int],
    ) -> None:
        while True:
            chunk = await asyncio.wait_for(
                reader.read(65536), self.policy.idle_timeout_s
            )
            if not chunk:
                if writer.can_write_eof():
                    writer.write_eof()
                return
            key = "sent" if upstream else "received"
            counters[key] += len(chunk)
            if (
                counters["sent"] + counters["received"]
                > self.policy.max_bytes_per_connection
            ):
                raise OverflowError("limite de bytes da ligação excedido")
            writer.write(chunk)
            await writer.drain()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._handlers.add(task)
        try:
            await self._handle_connection(reader, writer)
        finally:
            if task is not None:
                self._handlers.discard(task)

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self._closed or self._active >= self.policy.max_connections:
            await self._reject(writer, "503 Service Unavailable")
            writer.close()
            return
        self._active += 1
        destination = "?"
        port = 0
        protocol = "http"
        outcome = "error"
        truncated = False
        counters = {"sent": 0, "received": 0}
        target_writer: asyncio.StreamWriter | None = None
        try:
            request = await self._read_request(reader)
            destination, port, protocol = self._destination(request)
            if not self._permitted(destination, None):
                outcome = "denied"
                await self._reject(writer, "403 Forbidden")
                return
            target_reader, target_writer = await asyncio.open_connection(
                destination, port
            )
            peer = target_writer.get_extra_info("peername")
            if not self._permitted(destination, peer[0] if peer else None):
                outcome = "denied"
                await self._reject(writer, "403 Forbidden")
                return
            if request.method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                if request.prefix:
                    target_writer.write(request.prefix)
                    counters["sent"] += len(request.prefix)
                    await target_writer.drain()
            else:
                parsed = urlsplit(request.target)
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                if not parsed.scheme:
                    path = request.target
                lines = [f"{request.method} {path} {request.version}\r\n"]
                for name, value in request.headers:
                    if name.lower() not in (
                        "proxy-authorization",
                        "proxy-connection",
                        "connection",
                        "host",
                    ):
                        lines.append(f"{name}: {value}\r\n")
                host_header = destination if port == 80 else f"{destination}:{port}"
                lines.append(f"Host: {host_header}\r\n")
                lines.append("Connection: close\r\n\r\n")
                target_writer.write(
                    "".join(lines).encode("iso-8859-1") + request.prefix
                )
                counters["sent"] += len(request.prefix)
                await target_writer.drain()
            tasks = {
                asyncio.create_task(
                    self._copy(reader, target_writer, upstream=True, counters=counters)
                ),
                asyncio.create_task(
                    self._copy(target_reader, writer, upstream=False, counters=counters)
                ),
            }
            try:
                done, pending = await asyncio.wait(
                    tasks, return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    task.result()
                if pending:
                    done_later, still_pending = await asyncio.wait(
                        pending, timeout=self.policy.idle_timeout_s
                    )
                    for task in done_later:
                        task.result()
                    for task in still_pending:
                        task.cancel()
                        truncated = True
                        outcome = "limit"
                await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
            if outcome != "limit":
                outcome = "ok"
        except (ValueError, UnicodeError):
            outcome = "invalid"
            await self._reject(writer, "400 Bad Request")
        except OverflowError:
            outcome = "limit"
            truncated = True
        except (OSError, TimeoutError):
            outcome = "error"
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        finally:
            if target_writer is not None:
                target_writer.close()
            writer.close()
            for stream in (target_writer, writer):
                if stream is not None:
                    try:
                        await stream.wait_closed()
                    except (OSError, ConnectionError):
                        pass
            self._active -= 1
            if self.on_event is not None:
                self.on_event(
                    EgressEvent(
                        destination=destination,
                        port=port,
                        protocol=protocol,
                        bytes_sent=counters["sent"],
                        bytes_received=counters["received"],
                        outcome=outcome,
                        truncated=truncated,
                    )
                )
