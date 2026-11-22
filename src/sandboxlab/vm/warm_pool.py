"""Opt-in pool of pre-booted QEMU microVMs with exclusive leases."""

from __future__ import annotations

import atexit
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from ..backends.qemu_vm import (
    _NINEP_TAGS,
    WarmLease,
    _ctx_for,
    _kill,
    build_qemu_command,
    connect_agent,
    release_guest_cid,
    reserve_guest_cid,
)
from ..core.errors import InternalError, IsolationUnavailableError
from ..core.models import Capabilities, Profile, RunRequest


@dataclass(frozen=True)
class WarmPoolConfig:
    size: int = 1
    idle_timeout_s: float = 30.0
    max_uses: int = 8
    acquire_timeout_s: float = 30.0
    boot_timeout_s: float = 15.0

    def __post_init__(self) -> None:
        if not 1 <= self.size <= 8:
            raise ValueError("size must be between 1 and 8")
        if self.idle_timeout_s <= 0 or self.max_uses <= 0:
            raise ValueError("idle_timeout_s and max_uses must be positive")
        if self.acquire_timeout_s <= 0 or self.boot_timeout_s <= 0:
            raise ValueError("timeouts must be positive")


class QemuWarmPool:
    """Own QEMU processes; individual runs only receive a temporary lease."""

    def __init__(
        self,
        image: Path,
        caps: Capabilities,
        profile: Profile,
        *,
        config: WarmPoolConfig | None = None,
        root: Path | None = None,
        qemu_factory: Callable[[list[str], Any], Any] | None = None,
        agent_factory: Callable[[int], Any] | None = None,
    ) -> None:
        self.image = image
        self.caps = caps
        self.profile = profile
        self.config = config or WarmPoolConfig()
        self._owned_root = root is None
        self.root = root or Path(tempfile.mkdtemp(prefix="sandboxlab-warm-pool-"))
        self.root.mkdir(parents=True, exist_ok=True)
        self._qemu_factory = qemu_factory or self._spawn_qemu
        self._agent_factory = agent_factory or (
            lambda cid: connect_agent(cid, timeout_s=self.config.boot_timeout_s)
        )
        self._condition = threading.Condition()
        self._workers: list[dict[str, Any]] = []
        self._leases: dict[str, dict[str, Any]] = {}
        self._started = False
        self._closed = False
        self._last_error: str | None = None

    @staticmethod
    def _spawn_qemu(command: list[str], stderr: Any) -> subprocess.Popen:
        return subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
            start_new_session=True,
        )

    def start(self) -> None:
        with self._condition:
            if self._closed:
                raise IsolationUnavailableError("O warm-pool está encerrado.")
            if self._started:
                return
            self._started = True
        try:
            while len(self._workers) < self.config.size:
                self._add_worker(self._new_worker())
        except Exception:
            self.close()
            raise

    def _new_worker(self) -> dict[str, Any]:
        stage_root = self.root / f"worker-{uuid.uuid4().hex}"
        stage_root.mkdir(mode=0o755)
        (stage_root / "payload").mkdir()
        (stage_root / "empty-bundle").mkdir()
        (stage_root / "bundle").mkdir()
        console_log = stage_root / "console.log"
        cid, cid_handle = reserve_guest_cid(f"warm-{uuid.uuid4().hex}")
        command: list[str] = []
        proc: Any = None
        try:
            request = RunRequest(binary=Path("/usr/bin/true"))
            mounts = {
                "hostusr": Path("/usr"),
                "payload": stage_root / "payload",
                "bundle": stage_root / "bundle",
            }
            if set(mounts) != set(_NINEP_TAGS):
                raise InternalError("Exports 9p do warm-pool incompletos")
            command = build_qemu_command(
                request,
                _ctx_for(stage_root),
                self.profile,
                self.caps,
                self.image,
                cid,
                None,
                console_log,
                mounts,
            )
            started = time.monotonic()
            with (stage_root / "qemu.stderr.log").open("wb") as stderr:
                proc = self._qemu_factory(command, stderr)
            agent = self._agent_factory(cid)
            if agent is None:
                raise InternalError("O agente cancelou o arranque do warm-pool")
            agent.close()
            return {
                "proc": proc,
                "cid": cid,
                "cid_handle": cid_handle,
                "stage_root": stage_root,
                "console_log": console_log,
                "command": command,
                "pool_boot_ms": int((time.monotonic() - started) * 1000),
                "uses": 0,
                "busy": False,
                "last_used": time.monotonic(),
                "lease": None,
            }
        except Exception:
            if proc is not None:
                _kill(proc)
            release_guest_cid(cid_handle)
            shutil.rmtree(stage_root, ignore_errors=True)
            raise

    def _add_worker(self, worker: dict[str, Any]) -> None:
        with self._condition:
            if self._closed:
                self._close_worker(worker)
                return
            self._workers.append(worker)
            self._condition.notify_all()

    def _close_worker(self, worker: dict[str, Any]) -> None:
        proc = worker.get("proc")
        if proc is not None:
            _kill(proc)
        release_guest_cid(worker.get("cid_handle"))
        shutil.rmtree(worker["stage_root"], ignore_errors=True)

    def _retire_locked(self, worker: dict[str, Any]) -> None:
        if worker in self._workers:
            self._workers.remove(worker)
        self._close_worker(worker)

    def _reap_idle_locked(self) -> None:
        now = time.monotonic()
        for worker in list(self._workers):
            if (
                not worker["busy"]
                and now - worker["last_used"] >= self.config.idle_timeout_s
            ):
                self._retire_locked(worker)

    def acquire(self) -> WarmLease:
        self.start()
        deadline = time.monotonic() + self.config.acquire_timeout_s
        while True:
            with self._condition:
                if self._closed:
                    raise IsolationUnavailableError("O warm-pool está encerrado.")
                self._reap_idle_locked()
                for worker in self._workers:
                    if worker["busy"] or worker["proc"].poll() is not None:
                        continue
                    worker["busy"] = True
                    lease = WarmLease(
                        lease_id=uuid.uuid4().hex,
                        proc=worker["proc"],
                        cid=worker["cid"],
                        cid_handle=worker["cid_handle"],
                        stage_root=worker["stage_root"],
                        console_log=worker["console_log"],
                        command=list(worker["command"]),
                        pool_boot_ms=worker["pool_boot_ms"],
                    )
                    worker["lease"] = lease
                    self._leases[lease.lease_id] = worker
                    return lease
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IsolationUnavailableError(
                        "Nenhuma microVM quente disponível dentro do timeout."
                    )
                self._condition.wait(timeout=min(0.1, remaining))
            if len(self._workers) < self.config.size:
                try:
                    self._add_worker(self._new_worker())
                except Exception as exc:
                    raise IsolationUnavailableError(
                        f"Não consegui repor a microVM quente: {exc}"
                    ) from exc

    def release(self, lease: WarmLease, *, reusable: bool = True) -> None:
        replacement: dict[str, Any] | None = None
        with self._condition:
            worker = self._leases.pop(lease.lease_id, None)
            if worker is None:
                return
            worker["lease"] = None
            worker["uses"] += 1
            keep = (
                reusable
                and not lease.broken
                and not self._closed
                and worker["proc"].poll() is None
                and worker["uses"] < self.config.max_uses
            )
            if keep:
                worker["busy"] = False
                worker["last_used"] = time.monotonic()
                self._condition.notify_all()
                return
            self._retire_locked(worker)
            self._condition.notify_all()
        if not self._closed:
            try:
                replacement = self._new_worker()
                self._add_worker(replacement)
            except Exception as exc:  # noqa: BLE001 -- a reposição falha sem mascarar o resultado
                self._last_error = str(exc)

    def close(self) -> None:
        with self._condition:
            if self._closed:
                return
            self._closed = True
            workers = list(self._workers)
            self._workers.clear()
            self._leases.clear()
            for worker in workers:
                self._close_worker(worker)
            self._condition.notify_all()
        if self._owned_root:
            shutil.rmtree(self.root, ignore_errors=True)

    def stats(self) -> dict[str, Any]:
        with self._condition:
            return {
                "size": len(self._workers),
                "ready": sum(not worker["busy"] for worker in self._workers),
                "busy": sum(worker["busy"] for worker in self._workers),
                "closed": self._closed,
                "boot_ms": [worker["pool_boot_ms"] for worker in self._workers],
                "uses": [worker["uses"] for worker in self._workers],
                "last_error": self._last_error,
            }

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


_SHARED_POOLS: dict[tuple[str, str, str], QemuWarmPool] = {}
_SHARED_LOCK = threading.Lock()


def get_shared_pool(
    image: Path, caps: Capabilities, profile: Profile
) -> QemuWarmPool:
    """Return a process-local pool; CLI processes close it through atexit."""
    key = (
        str(image.resolve()),
        profile.model_dump_json(),
        caps.vm_accel,
    )
    with _SHARED_LOCK:
        pool = _SHARED_POOLS.get(key)
        if pool is None or pool.stats()["closed"]:
            pool = QemuWarmPool(image, caps, profile)
            _SHARED_POOLS[key] = pool
        return pool


def close_shared_pools() -> None:
    with _SHARED_LOCK:
        pools = list(_SHARED_POOLS.values())
        _SHARED_POOLS.clear()
    for pool in pools:
        pool.close()


def _close_at_exit() -> None:
    close_shared_pools()



atexit.register(_close_at_exit)
