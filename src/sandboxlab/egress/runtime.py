"""Synchronous lifecycle wrapper for an asyncio EgressBroker in a thread."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Self

from ..core.errors import InternalError
from .broker import EgressBroker, EgressEvent, EgressPolicy


class EgressRuntime:
    """Own one broker per run; no global sockets or cross-run event sharing."""

    def __init__(self, workdir: Path, policy: EgressPolicy | None = None) -> None:
        self.socket_path = workdir / "egress.sock"
        self.bridge_path = Path(__file__).with_name("client_bridge.py")
        self.policy = policy or EgressPolicy()
        self._events: list[EgressEvent] = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._broker: EgressBroker | None = None
        self._thread: threading.Thread | None = None
        self._error: BaseException | None = None

    def _record(self, event: EgressEvent) -> None:
        with self._lock:
            self._events.append(event)

    def start(self) -> EgressRuntime:
        if self._thread is not None:
            return self
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if not self._ready.wait(15) or self._error is not None:
            raise InternalError(f"Não consegui iniciar o broker de rede: {self._error}")
        return self

    def _run(self) -> None:
        assert self._loop is not None
        asyncio.set_event_loop(self._loop)

        async def main() -> None:
            broker = EgressBroker(
                self.policy,
                on_event=self._record,
                unix_path=self.socket_path,
            )
            await broker.start()
            self._broker = broker
            self._ready.set()
            await asyncio.Event().wait()

        try:
            self._loop.run_until_complete(main())
        except Exception as exc:  # noqa: BLE001 -- start() propaga qualquer falha do broker
            self._error = exc
            self._ready.set()
        finally:
            self._loop.close()

    def events(self) -> list[EgressEvent]:
        with self._lock:
            return list(self._events)

    def close(self) -> None:
        loop = self._loop
        broker = self._broker
        if loop is not None and broker is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(broker.close(), loop)
            try:
                future.result(timeout=10)
            except (TimeoutError, RuntimeError):
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._thread = None
        self._broker = None
        self._loop = None

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, *_args: object) -> None:
        self.close()
