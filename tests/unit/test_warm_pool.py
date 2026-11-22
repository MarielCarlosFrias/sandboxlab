"""Exclusive lease, retirement and cleanup tests for the QEMU warm pool."""

from __future__ import annotations

import time

import pytest

from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.core.models import Capabilities, Profile
from sandboxlab.vm import warm_pool
from sandboxlab.vm.warm_pool import QemuWarmPool, WarmPoolConfig


class FakeProc:
    next_pid = 1000

    def __init__(self):
        type(self).next_pid += 1
        self.pid = type(self).next_pid
        self.returncode = None
        self.killed = False

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class FakeAgent:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def make_pool(tmp_path, monkeypatch, **overrides):
    monkeypatch.setattr(
        warm_pool,
        "build_qemu_command",
        lambda *args: ["fake-qemu", str(args[5])],
    )
    counter = [3]

    def reserve(_):
        counter[0] += 1
        return counter[0], object()

    monkeypatch.setattr(warm_pool, "reserve_guest_cid", reserve)
    monkeypatch.setattr(warm_pool, "release_guest_cid", lambda handle: None)
    monkeypatch.setattr(warm_pool, "_kill", lambda proc: proc.kill())
    config = WarmPoolConfig(
        size=overrides.pop("size", 1),
        idle_timeout_s=overrides.pop("idle_timeout_s", 30.0),
        max_uses=overrides.pop("max_uses", 8),
        acquire_timeout_s=overrides.pop("acquire_timeout_s", 0.1),
        boot_timeout_s=1.0,
    )
    return QemuWarmPool(
        tmp_path / "image",
        Capabilities(vm_accel="kvm", vm_installed=True),
        Profile(name="vm-paranoico"),
        config=config,
        root=tmp_path / "pool",
        qemu_factory=lambda command, stderr: FakeProc(),
        agent_factory=lambda cid: FakeAgent(),
    )


def test_exclusive_lease_and_reuse(tmp_path, monkeypatch):
    pool = make_pool(tmp_path, monkeypatch)
    pool.start()
    first = pool.acquire()
    with pytest.raises(IsolationUnavailableError):
        pool.acquire()
    pool.release(first)
    second = pool.acquire()
    assert second.proc is first.proc
    assert second.lease_id != first.lease_id
    pool.release(second)
    pool.close()


def test_broken_lease_is_destroyed_and_replaced(tmp_path, monkeypatch):
    pool = make_pool(tmp_path, monkeypatch)
    first = pool.acquire()
    old_proc = first.proc
    first.broken = True
    pool.release(first)
    assert old_proc.killed
    second = pool.acquire()
    assert second.proc is not old_proc
    pool.release(second)
    pool.close()


def test_max_uses_forces_replacement(tmp_path, monkeypatch):
    pool = make_pool(tmp_path, monkeypatch, max_uses=1)
    first = pool.acquire()
    old_proc = first.proc
    pool.release(first)
    assert old_proc.killed
    second = pool.acquire()
    assert second.proc is not old_proc
    pool.release(second)
    pool.close()


def test_idle_worker_is_reaped(tmp_path, monkeypatch):
    pool = make_pool(tmp_path, monkeypatch, idle_timeout_s=0.05)
    first = pool.acquire()
    old_proc = first.proc
    pool.release(first)
    time.sleep(0.08)
    second = pool.acquire()
    assert old_proc.killed
    assert second.proc is not old_proc
    pool.release(second)
    pool.close()


def test_replacement_failure_does_not_mask_release(tmp_path, monkeypatch):
    pool = make_pool(tmp_path, monkeypatch)
    lease = pool.acquire()
    lease.broken = True
    pool._new_worker = lambda: (_ for _ in ()).throw(RuntimeError("replacement failed"))
    pool.release(lease)
    assert "replacement failed" in pool.stats()["last_error"]
    pool.close()


def test_close_kills_workers_and_prevents_acquire(tmp_path, monkeypatch):
    pool = make_pool(tmp_path, monkeypatch)
    lease = pool.acquire()
    proc = lease.proc
    pool.close()
    assert proc.killed
    assert pool.stats()["closed"]
    with pytest.raises(IsolationUnavailableError):
        pool.acquire()


def test_factory_failure_closes_pool(tmp_path, monkeypatch):
    monkeypatch.setattr(warm_pool, "build_qemu_command", lambda *args: ["fake"])
    monkeypatch.setattr(warm_pool, "reserve_guest_cid", lambda _: (3, object()))
    monkeypatch.setattr(warm_pool, "release_guest_cid", lambda handle: None)
    monkeypatch.setattr(warm_pool, "_kill", lambda proc: None)
    pool = QemuWarmPool(
        tmp_path / "image",
        Capabilities(vm_accel="kvm", vm_installed=True),
        Profile(name="vm-paranoico"),
        root=tmp_path / "pool",
        qemu_factory=lambda command, stderr: (_ for _ in ()).throw(
            RuntimeError("boom")
        ),
        agent_factory=lambda cid: FakeAgent(),
    )
    with pytest.raises(RuntimeError, match="boom"):
        pool.start()
    assert pool.stats()["closed"]
