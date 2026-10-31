"""Cancellation registry (D41): cancel a run from another request.

The GUI cancels through the `RunRequest.cancel_event` (same process).
The REST API and the MCP server get there through this registry: the
caller picks the `run_id` BEFORE the run starts, and then asks to cancel
it (`POST /runs/{id}/cancel`, tool `sandbox_cancel`, Ctrl-C in the CLI).
"""

from __future__ import annotations

import threading

_registry: dict[str, threading.Event] = {}
_lock = threading.Lock()


def register(run_id: str) -> threading.Event:
    """Register a run and return the event that cancels it."""
    event = threading.Event()
    with _lock:
        _registry[run_id] = event
    return event


def unregister(run_id: str) -> None:
    with _lock:
        _registry.pop(run_id, None)


def get(run_id: str) -> threading.Event | None:
    with _lock:
        return _registry.get(run_id)


def cancel(run_id: str) -> bool:
    """Ask the run to stop. True if there was a run to cancel."""
    event = get(run_id)
    if event is None:
        return False
    event.set()
    return True


def running() -> list[str]:
    """The ids of the runs that can still be cancelled."""
    with _lock:
        return sorted(_registry)
