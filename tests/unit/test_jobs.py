"""Durability and state-machine tests for the SQLite JobStore."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from sandboxlab.core.jobs import (
    InvalidTransitionError,
    JobStatus,
    JobStore,
    QuotaExceededError,
)


def test_create_get_list_and_persistence(tmp_path):
    path = tmp_path / "jobs.db"
    store = JobStore(path)
    created = store.create({"binary": "/tmp/prog", "args": ["x"]}, profile="strict")
    assert created.status is JobStatus.QUEUED
    assert created.id.isalnum()
    assert store.get(created.id).request["args"] == ["x"]

    reopened = JobStore(path)
    assert reopened.get(created.id).id == created.id
    assert reopened.list(profile="strict", limit=1) == [created]
    assert reopened.list(status=JobStatus.QUEUED) == [created]


def test_valid_lifecycle_and_invalid_transition(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    job = store.create({}, profile="strict")
    running = store.transition(job.id, JobStatus.RUNNING)
    assert running.started_at is not None
    finished = store.transition(job.id, JobStatus.SUCCEEDED, report={"exit_code": 0})
    assert finished.status is JobStatus.SUCCEEDED
    assert finished.report == {"exit_code": 0}
    assert finished.finished_at is not None
    with pytest.raises(InvalidTransitionError):
        store.transition(job.id, JobStatus.RUNNING)


def test_cancel_is_idempotent(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    job = store.create({}, profile="strict")
    cancelled = store.cancel(job.id, reason="user requested")
    assert cancelled.status is JobStatus.CANCELLED
    assert store.cancel(job.id).reason == "user requested"


def test_recovery_fails_only_running_jobs(tmp_path):
    path = tmp_path / "jobs.db"
    store = JobStore(path)
    queued = store.create({}, profile="strict")
    running = store.create({}, profile="strict")
    store.transition(running.id, JobStatus.RUNNING)

    recovered = JobStore(path, recover=True)
    assert recovered.get(queued.id).status is JobStatus.QUEUED
    failed = recovered.get(running.id)
    assert failed.status is JobStatus.FAILED
    assert "interrupted" in failed.reason


def test_concurrent_create_and_transition(tmp_path):
    path = tmp_path / "jobs.db"
    store = JobStore(path)

    def create_and_start(index: int):
        job = store.create({"index": index}, profile="strict")
        store.transition(job.id, JobStatus.RUNNING)
        return job.id

    with ThreadPoolExecutor(max_workers=6) as pool:
        ids = list(pool.map(create_and_start, range(18)))
    assert len(set(ids)) == 18
    assert len(store.list(status=JobStatus.RUNNING)) == 18


def test_json_and_report_validation(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    with pytest.raises(TypeError):
        store.create([], profile="strict")
    job = store.create({}, profile="strict")
    with pytest.raises(ValueError):
        store.transition(job.id, JobStatus.RUNNING, report={})


def test_running_quota_is_enforced_atomically(tmp_path):
    store = JobStore(tmp_path / "jobs.db", max_running=1)
    first = store.create({}, profile="strict")
    second = store.create({}, profile="strict")
    store.transition(first.id, JobStatus.RUNNING)
    with pytest.raises(QuotaExceededError):
        store.transition(second.id, JobStatus.RUNNING)
    assert store.get(second.id).status is JobStatus.QUEUED
    store.transition(first.id, JobStatus.SUCCEEDED)
    assert store.transition(second.id, JobStatus.RUNNING).status is JobStatus.RUNNING


def test_profile_and_queue_quotas(tmp_path):
    store = JobStore(tmp_path / "jobs.db", max_per_profile=1, max_queued=2)
    first = store.create({}, profile="strict")
    second = store.create({}, profile="strict")
    with pytest.raises(QuotaExceededError):
        store.create({}, profile="lenient")
    store.transition(first.id, JobStatus.RUNNING)
    other = store.create({}, profile="lenient")
    with pytest.raises(QuotaExceededError):
        store.transition(second.id, JobStatus.RUNNING)
    assert store.transition(other.id, JobStatus.RUNNING).status is JobStatus.RUNNING


def test_audit_chain_and_tamper_detection(tmp_path):
    path = tmp_path / "jobs.db"
    store = JobStore(path)
    job = store.create({}, profile="strict")
    store.transition(job.id, JobStatus.RUNNING)
    store.cancel(job.id, reason="stop")
    events = store.audit(job.id)
    assert [event.action for event in events] == ["created", "transition", "cancelled"]
    assert store.verify_audit() is True

    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE audit_events SET details_json = ? WHERE id = ?",
            ('{"profile":"admin"}', events[0].id),
        )
    assert store.verify_audit() is False


def test_invalid_transition_leaves_no_audit_event(tmp_path):
    store = JobStore(tmp_path / "jobs.db")
    job = store.create({}, profile="strict")
    with pytest.raises(InvalidTransitionError):
        store.transition(job.id, JobStatus.SUCCEEDED)
    assert len(store.audit(job.id)) == 1
    assert store.verify_audit() is True
