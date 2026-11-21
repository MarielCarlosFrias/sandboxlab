"""Approval lifecycle, atomicity and audit-chain tests."""

from __future__ import annotations

import threading
from dataclasses import replace

import pytest

from sandboxlab.policy import (
    Action,
    ApprovalDeniedError,
    ApprovalManager,
    ApprovalStatus,
    Decision,
    Policy,
    PolicyRule,
)


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def test_ask_requires_explicit_approval_and_bind_scope(tmp_path):
    target = tmp_path / "target.bin"
    policy = Policy(rules=(PolicyRule(Action.WRITE, Decision.ASK, path=tmp_path),))
    manager = ApprovalManager(policy)
    request = manager.request(Action.WRITE, path=target)
    assert request.status is ApprovalStatus.PENDING
    assert not manager.consume(request.id, Action.WRITE, path=target)
    assert manager.approve(request.id)
    assert manager.get(request.id).status is ApprovalStatus.APPROVED
    assert not manager.consume(request.id, Action.WRITE, path=tmp_path / "other")
    assert manager.consume(request.id, Action.WRITE, path=target)
    assert manager.get(request.id).status is ApprovalStatus.CONSUMED
    assert not manager.consume(request.id, Action.WRITE, path=target)


def test_deny_is_not_approvable(tmp_path):
    manager = ApprovalManager(Policy())
    with pytest.raises(ApprovalDeniedError):
        manager.request(Action.DELETE, path=tmp_path / "never")
    assert manager.verify_audit()
    assert manager.audit_log[0].event == "request_rejected"


def test_expiry_blocks_approve_and_consume():
    clock = Clock()
    manager = ApprovalManager(clock=clock, default_ttl_s=5)
    first = manager.request(Action.RUN)
    clock.now += 5
    assert not manager.approve(first.id)
    assert manager.get(first.id).status is ApprovalStatus.EXPIRED

    second = manager.request(Action.RUN, ttl_s=10)
    assert manager.approve(second.id)
    clock.now += 10
    assert not manager.consume(second.id)
    assert manager.get(second.id).status is ApprovalStatus.EXPIRED


def test_only_one_thread_can_consume():
    manager = ApprovalManager()
    request = manager.request(Action.EXECUTE)
    assert manager.approve(request)
    barrier = threading.Barrier(25)
    results = []
    results_lock = threading.Lock()

    def worker():
        barrier.wait()
        result = manager.consume(request.id, Action.EXECUTE)
        with results_lock:
            results.append(result)

    threads = [threading.Thread(target=worker) for _ in range(24)]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join(timeout=10)
    assert all(not thread.is_alive() for thread in threads)
    assert results.count(True) == 1
    assert results.count(False) == 23
    assert manager.verify_audit_chain()


def test_audit_detects_modification_reordering_and_truncation():
    manager = ApprovalManager()
    request = manager.request(Action.WEB_FETCH, host="Example.TEST", port=443)
    assert manager.approve(request.id)
    assert manager.consume(request.id, Action.WEB_FETCH, host="example.test", port=443)
    chain = list(manager.audit_log)
    assert manager.verify_audit(chain)

    changed = chain.copy()
    changed[0] = replace(changed[0], host="attacker.test")
    assert not manager.verify_audit(changed)
    reordered = chain.copy()
    reordered[0], reordered[1] = reordered[1], reordered[0]
    assert not manager.verify_audit(reordered)

    manager._audit.pop()
    assert not manager.verify_audit()


def test_external_snapshot_cannot_forge_manager_approval():
    manager = ApprovalManager()
    request = manager.request(Action.SETTINGS)
    forged = replace(request, status=ApprovalStatus.APPROVED)
    assert not manager.consume(forged)
    assert not manager.consume(request.id)
    assert manager.approve(forged)
    assert manager.consume(request.id)
