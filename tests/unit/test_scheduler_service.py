"""Deterministic delivery, retry, recovery and shutdown tests."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime, timedelta

import pytest

from sandboxlab.core.scheduler import Scheduler, TaskStatus
from sandboxlab.core.scheduler_service import (
    DeliveryStatus,
    SchedulerService,
    SubagentRegistryAdapter,
    idempotency_key,
)
from sandboxlab.core.subagents import SubagentRegistry

NOW = datetime(2020, 1, 2, 12, tzinfo=UTC)
RULE = "DTSTART:20200101T090000Z\nRRULE:FREQ=DAILY;COUNT=1"


def make_task(tmp_path, *, target="this_session"):
    scheduler = Scheduler(tmp_path / "schedule.db")
    task = scheduler.create("test", "do work", RULE, target=target)
    return scheduler, task


def make_service(scheduler, handlers, **kwargs):
    kwargs.setdefault("clock", lambda: NOW)
    return SchedulerService(scheduler, handlers, **kwargs)


def test_no_handlers_and_missing_target_do_not_execute_or_ack(tmp_path):
    scheduler, task = make_task(tmp_path, target="new")
    service = make_service(scheduler, {})

    assert service.run_once(now=NOW) == []
    assert scheduler.get(task.id).last_delivered_at is None
    assert service.list_deliveries() == []

    called = []
    service.register_handler("this_session", called.append)
    assert service.run_once(now=NOW) == []
    assert called == []
    assert scheduler.get(task.id).status is TaskStatus.ACTIVE


def test_success_acknowledges_and_persists_audit_in_separate_db(tmp_path):
    scheduler, task = make_task(tmp_path)
    deliveries = []
    service = make_service(scheduler, {"this_session": deliveries.append})

    result = service.run_once(now=NOW)

    assert len(result) == 1
    assert result[0].status is DeliveryStatus.SUCCEEDED
    assert result[0].acknowledged_at is not None
    assert scheduler.get(task.id).status is TaskStatus.ENDED
    assert len(deliveries) == 1
    context = deliveries[0]
    assert context.attempt == 1
    assert context.idempotency_key == idempotency_key(task.id, context.scheduled_at)
    assert service.db_path == tmp_path / "schedule-deliveries.db"
    assert service.db_path != scheduler.db_path
    with sqlite3.connect(scheduler.db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "schedule_delivery_audit" not in tables
    assert [event.action for event in service.audit()] == [
        "discovered",
        "attempt_started",
        "handler_succeeded",
        "acknowledged",
    ]

    reopened = make_service(scheduler, {})
    assert [event.action for event in reopened.audit()] == [
        "discovered",
        "attempt_started",
        "handler_succeeded",
        "acknowledged",
    ]


def test_duplicate_poll_does_not_repeat_successful_handler(tmp_path):
    scheduler, task = make_task(tmp_path)
    keys = []
    service = make_service(
        scheduler,
        {"this_session": lambda delivery: keys.append(delivery.idempotency_key)},
    )

    first = service.run_once(now=NOW)
    second = service.run_once(now=NOW + timedelta(days=1))

    assert len(first) == 1
    assert second == []
    assert len(keys) == 1
    assert len(service.list_deliveries()) == 1
    assert scheduler.get(task.id).status is TaskStatus.ENDED


def test_failure_waits_for_backoff_then_retries_without_early_ack(tmp_path):
    scheduler, task = make_task(tmp_path)
    attempts = []

    def flaky(delivery):
        attempts.append(delivery.attempt)
        if len(attempts) < 3:
            raise RuntimeError("try again")

    service = make_service(
        scheduler,
        {"this_session": flaky},
        max_attempts=3,
        backoff_base=5,
        backoff_factor=2,
    )

    first = service.run_once(now=NOW)[0]
    assert first.status is DeliveryStatus.PENDING
    assert first.next_attempt_at == (NOW + timedelta(seconds=5)).isoformat()
    assert scheduler.get(task.id).last_delivered_at is None
    assert service.run_once(now=NOW + timedelta(seconds=4)) == []

    second = service.run_once(now=NOW + timedelta(seconds=5))[0]
    assert second.status is DeliveryStatus.PENDING
    assert second.next_attempt_at == (NOW + timedelta(seconds=15)).isoformat()
    assert service.run_once(now=NOW + timedelta(seconds=14)) == []

    third = service.run_once(now=NOW + timedelta(seconds=15))[0]
    assert third.status is DeliveryStatus.SUCCEEDED
    assert attempts == [1, 2, 3]
    assert third.attempts == 3
    assert scheduler.get(task.id).status is TaskStatus.ENDED


def test_dead_letter_pauses_task_and_keeps_occurrence_and_state(tmp_path):
    scheduler, task = make_task(tmp_path)
    attempts = []

    def always_fails(delivery):
        attempts.append(delivery.attempt)
        raise RuntimeError("permanent")

    service = make_service(
        scheduler,
        {"this_session": always_fails},
        max_attempts=2,
        backoff_base=1,
    )
    original_scheduled_at = task.next_scheduled_at

    service.run_once(now=NOW)
    dead = service.run_once(now=NOW + timedelta(seconds=1))[0]

    assert dead.status is DeliveryStatus.DEAD_LETTER
    assert dead.attempts == 2
    paused = scheduler.get(task.id)
    assert paused.status is TaskStatus.PAUSED
    assert paused.next_scheduled_at == original_scheduled_at
    assert paused.last_delivered_at is None
    assert service.list_deliveries(status=DeliveryStatus.DEAD_LETTER) == [dead]
    assert service.audit()[-2].action == "dead_letter"
    assert service.audit()[-1].action == "task_paused"

    scheduler.resume(task.id)
    assert service.run_once(now=NOW + timedelta(seconds=2)) == []
    assert attempts == [1, 2]
    assert scheduler.get(task.id).status is TaskStatus.PAUSED


def test_restart_recovers_interrupted_attempt_with_same_key(tmp_path):
    scheduler, task = make_task(tmp_path)

    class SimulatedCrash(BaseException):
        pass

    def crash(_delivery):
        raise SimulatedCrash

    first = make_service(scheduler, {"this_session": crash}, max_attempts=3)
    with pytest.raises(SimulatedCrash):
        first.run_once(now=NOW)

    running = first.list_deliveries()[0]
    assert running.status is DeliveryStatus.RUNNING
    assert running.attempts == 1

    delivered = []
    restarted = make_service(
        Scheduler(scheduler.db_path),
        {"this_session": delivered.append},
        max_attempts=3,
    )
    recovered = restarted.list_deliveries()[0]
    assert recovered.status is DeliveryStatus.PENDING
    assert recovered.idempotency_key == running.idempotency_key
    assert recovered.attempts == 1

    result = restarted.run_once(now=NOW)[0]
    assert result.status is DeliveryStatus.SUCCEEDED
    assert result.attempts == 2
    assert result.idempotency_key == running.idempotency_key
    assert len(delivered) == 1
    assert delivered[0].idempotency_key == running.idempotency_key
    assert "recovered" in [event.action for event in restarted.audit()]
    assert Scheduler(scheduler.db_path).get(task.id).status is TaskStatus.ENDED


def test_background_start_stop_uses_event_and_is_idempotent(tmp_path):
    scheduler, _task = make_task(tmp_path)
    delivered = threading.Event()

    def handler(_delivery):
        delivered.set()

    service = make_service(
        scheduler,
        {"this_session": handler},
        poll_interval=0.01,
    )
    thread = service.start()
    assert service.start() is thread
    assert delivered.wait(timeout=2)
    service.stop(timeout=2)
    service.stop(timeout=2)

    assert not thread.is_alive()
    assert not service.is_running
    assert service._stop_event.is_set()
    assert service.last_background_error is None


def test_subagent_adapter_only_uses_explicit_registry_messages(tmp_path):
    scheduler, _task = make_task(tmp_path, target="new")
    registry = SubagentRegistry(tmp_path / "agents")
    registry.create("receiver", "scheduled recipient", worker=lambda _agent: None)
    adapter = SubagentRegistryAdapter(registry, agent="receiver")
    service = make_service(scheduler, {"new": adapter})

    result = service.run_once(now=NOW)

    assert result[0].status is DeliveryStatus.SUCCEEDED
    messages = registry.messages("receiver")
    assert len(messages) == 1
    assert messages[0].content == "do work"
