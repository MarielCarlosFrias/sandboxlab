"""SQLite persistence and cross-process one-shot approval tests."""

from __future__ import annotations

import sqlite3
import threading

import pytest

from sandboxlab.policy import (
    Action,
    ApprovalIntegrityError,
    ApprovalStatus,
    Decision,
    PersistentApprovalManager,
    Policy,
    PolicyRule,
)


def _policy(tmp_path):
    return Policy(rules=(PolicyRule(Action.READ, Decision.ASK, path=str(tmp_path)),))


def test_restart_preserves_request_approval_and_single_consume(tmp_path):
    path = tmp_path / "approvals.db"
    policy = _policy(tmp_path)
    manager = PersistentApprovalManager(policy, persistence_path=path)
    request = manager.request(Action.READ, path=tmp_path / "file.txt")

    reopened = PersistentApprovalManager(policy, persistence_path=path)
    assert reopened.get(request.id).status is ApprovalStatus.PENDING
    assert reopened.approve(request.id)

    consumed_manager = PersistentApprovalManager(policy, persistence_path=path)
    assert consumed_manager.consume(request.id, path=tmp_path / "file.txt")

    final = PersistentApprovalManager(policy, persistence_path=path)
    assert final.get(request.id).status is ApprovalStatus.CONSUMED
    assert not final.consume(request.id, path=tmp_path / "file.txt")
    assert final.verify_audit()


def test_unapproved_request_does_not_become_approved_after_restart(tmp_path):
    path = tmp_path / "approvals.db"
    policy = _policy(tmp_path)
    manager = PersistentApprovalManager(policy, persistence_path=path)
    request = manager.request(Action.READ, path=tmp_path / "file.txt")
    reopened = PersistentApprovalManager(policy, persistence_path=path)
    assert not reopened.consume(request.id)


def test_expired_persisted_approval_cannot_be_consumed(tmp_path):
    path = tmp_path / "approvals.db"
    policy = _policy(tmp_path)
    now = [0.0]
    manager = PersistentApprovalManager(
        policy, persistence_path=path, clock=lambda: now[0], default_ttl_s=1
    )
    request = manager.request(Action.READ, path=tmp_path / "file.txt")
    assert manager.approve(request.id)
    now[0] = 2.0
    reopened = PersistentApprovalManager(
        policy, persistence_path=path, clock=lambda: now[0], default_ttl_s=1
    )
    assert not reopened.consume(request.id)
    assert reopened.get(request.id).status is ApprovalStatus.EXPIRED


def test_concurrent_managers_allow_only_one_consume(tmp_path):
    path = tmp_path / "approvals.db"
    policy = _policy(tmp_path)
    manager = PersistentApprovalManager(policy, persistence_path=path)
    request = manager.request(Action.READ, path=tmp_path / "file.txt")
    assert manager.approve(request.id)
    managers = [
        PersistentApprovalManager(policy, persistence_path=path) for _ in range(12)
    ]
    results = []
    barrier = threading.Barrier(len(managers))

    def consume(current):
        barrier.wait()
        results.append(current.consume(request.id))

    threads = [
        threading.Thread(target=consume, args=(current,)) for current in managers
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert all(not thread.is_alive() for thread in threads)
    assert sum(results) == 1


def test_tampered_database_fails_closed(tmp_path):
    path = tmp_path / "approvals.db"
    policy = _policy(tmp_path)
    manager = PersistentApprovalManager(policy, persistence_path=path)
    request = manager.request(Action.READ, path=tmp_path / "file.txt")
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE approval_audit SET hash = 'tampered' WHERE request_id = ?",
            (request.id,),
        )
    with pytest.raises(ApprovalIntegrityError):
        PersistentApprovalManager(policy, persistence_path=path)
