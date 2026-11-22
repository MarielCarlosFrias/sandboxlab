"""Atomic delivery, replay, rollback and scheduler integration tests."""

from __future__ import annotations

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import pytest

from sandboxlab.core.scheduler import (
    Occurrence,
    ScheduledTask,
    Scheduler,
    TaskStatus,
)
from sandboxlab.core.scheduler_service import DeliveryContext, DeliveryStatus
from sandboxlab.core.transactional_delivery import (
    IneligibleHandlerError,
    TransactionalDelivery,
    TransactionalSchedulerService,
)

NOW = datetime(2020, 1, 2, 12, tzinfo=UTC)
SCHEDULED = datetime(2020, 1, 1, 9, tzinfo=UTC)
RULE = "DTSTART:20200101T090000Z\nRRULE:FREQ=DAILY;COUNT=1"


def make_context(key: str = "task:2020-01-01T09:00:00+00:00") -> DeliveryContext:
    task = ScheduledTask(
        id="task",
        title="test",
        prompt="do work",
        rrule=RULE,
        target="this_session",
        status=TaskStatus.ACTIVE,
        created_at=NOW.isoformat(),
        updated_at=NOW.isoformat(),
        next_scheduled_at=SCHEDULED.isoformat(),
        next_scheduled_local=SCHEDULED.isoformat(),
        last_delivered_at=None,
    )
    return DeliveryContext(
        task=task,
        occurrence=Occurrence(SCHEDULED, "UTC"),
        idempotency_key=key,
        attempt=1,
    )


def create_effect_tables(path) -> None:
    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            CREATE TABLE effects (
                idempotency_key TEXT NOT NULL,
                value TEXT NOT NULL
            );
            CREATE TABLE acknowledgements (
                idempotency_key TEXT NOT NULL
            );
            """
        )


def table_count(path, table: str) -> int:
    assert table in {
        "effects",
        "acknowledgements",
        "transactional_deliveries",
    }
    with sqlite3.connect(path) as connection:
        return connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def test_success_commits_effect_result_and_ack_together(tmp_path):
    path = tmp_path / "delivery.db"
    create_effect_tables(path)
    context = make_context()
    observed = []

    def handler(connection, delivery):
        observed.append(("handler", connection.in_transaction))
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, ?)",
            (delivery.idempotency_key, "done"),
        )
        return {"key": delivery.idempotency_key, "values": [1, 2]}

    def acknowledge(connection, delivery):
        observed.append(("ack", connection.in_transaction))
        connection.execute(
            "INSERT INTO acknowledgements (idempotency_key) VALUES (?)",
            (delivery.idempotency_key,),
        )

    delivery = TransactionalDelivery(path, handler)
    result = delivery.deliver(context, acknowledge)

    assert result == {"key": context.idempotency_key, "values": [1, 2]}
    assert observed == [("handler", True), ("ack", True)]
    assert table_count(path, "effects") == 1
    assert table_count(path, "acknowledgements") == 1
    assert table_count(path, "transactional_deliveries") == 1
    assert delivery.result(context.idempotency_key) == result
    with sqlite3.connect(path) as connection:
        indexes = connection.execute(
            "PRAGMA index_list(transactional_deliveries)"
        ).fetchall()
        row = connection.execute(
            "SELECT result_json, acknowledged_at FROM transactional_deliveries"
        ).fetchone()
    assert any(index[2] for index in indexes)
    assert row[1] is not None


def test_duplicate_and_restart_return_result_without_repeating_handler(tmp_path):
    path = tmp_path / "delivery.db"
    create_effect_tables(path)
    context = make_context()
    calls = []
    acknowledgements = []

    def handler(connection, delivery):
        calls.append(delivery.idempotency_key)
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, 'done')",
            (delivery.idempotency_key,),
        )
        return {"attempt": delivery.attempt, "payload": ["persistent"]}

    def acknowledge(connection, delivery):
        acknowledgements.append(delivery.idempotency_key)
        connection.execute(
            "INSERT INTO acknowledgements (idempotency_key) VALUES (?)",
            (delivery.idempotency_key,),
        )

    first = TransactionalDelivery(path, handler)
    expected = first.deliver(context, acknowledge)
    duplicate = first.deliver(context, acknowledge)

    def unexpected_handler(_connection, _delivery):
        raise AssertionError("handler repeated after restart")

    def unexpected_acknowledge(_connection, _delivery):
        raise AssertionError("acknowledgement repeated after restart")

    restarted = TransactionalDelivery(path, unexpected_handler)
    replayed = restarted.deliver(context, unexpected_acknowledge)

    assert duplicate == expected
    assert replayed == expected
    assert restarted.result(context.idempotency_key) == expected
    assert calls == [context.idempotency_key]
    assert acknowledgements == [context.idempotency_key]
    assert table_count(path, "effects") == 1
    assert table_count(path, "acknowledgements") == 1
    assert table_count(path, "transactional_deliveries") == 1


def test_handler_failure_rolls_back_effect_and_delivery_record(tmp_path):
    path = tmp_path / "delivery.db"
    create_effect_tables(path)
    acknowledgements = []

    def failing_handler(connection, delivery):
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, 'partial')",
            (delivery.idempotency_key,),
        )
        raise RuntimeError("failed after effect")

    def acknowledge(_connection, delivery):
        acknowledgements.append(delivery.idempotency_key)

    delivery = TransactionalDelivery(path, failing_handler)
    with pytest.raises(RuntimeError, match="failed after effect"):
        delivery.deliver(make_context(), acknowledge)

    assert acknowledgements == []
    assert table_count(path, "effects") == 0
    assert table_count(path, "transactional_deliveries") == 0


def test_ack_failure_rolls_back_effect_and_partial_ack(tmp_path):
    path = tmp_path / "delivery.db"
    create_effect_tables(path)

    def handler(connection, delivery):
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, 'partial')",
            (delivery.idempotency_key,),
        )
        return {"not_committed": True}

    def failing_acknowledge(connection, delivery):
        connection.execute(
            "INSERT INTO acknowledgements (idempotency_key) VALUES (?)",
            (delivery.idempotency_key,),
        )
        raise RuntimeError("ack failed after write")

    delivery = TransactionalDelivery(path, handler)
    with pytest.raises(RuntimeError, match="ack failed after write"):
        delivery.deliver(make_context(), failing_acknowledge)

    assert table_count(path, "effects") == 0
    assert table_count(path, "acknowledgements") == 0
    assert table_count(path, "transactional_deliveries") == 0


def test_unserializable_result_rolls_back_effect_and_ack(tmp_path):
    path = tmp_path / "delivery.db"
    create_effect_tables(path)

    def handler(connection, delivery):
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, 'partial')",
            (delivery.idempotency_key,),
        )
        return object()

    def acknowledge(connection, delivery):
        connection.execute(
            "INSERT INTO acknowledgements (idempotency_key) VALUES (?)",
            (delivery.idempotency_key,),
        )

    delivery = TransactionalDelivery(path, handler)
    with pytest.raises(ValueError, match="JSON serializable"):
        delivery.deliver(make_context(), acknowledge)

    assert table_count(path, "effects") == 0
    assert table_count(path, "acknowledgements") == 0
    assert table_count(path, "transactional_deliveries") == 0


def test_concurrent_deliveries_execute_one_handler_and_one_ack(tmp_path):
    path = tmp_path / "delivery.db"
    create_effect_tables(path)
    context = make_context()
    calls = []
    calls_lock = threading.Lock()
    start = threading.Barrier(2)

    def handler(connection, delivery):
        with calls_lock:
            calls.append(delivery.idempotency_key)
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, 'done')",
            (delivery.idempotency_key,),
        )
        time.sleep(0.05)
        return {"winner": delivery.attempt}

    def acknowledge(connection, delivery):
        connection.execute(
            "INSERT INTO acknowledgements (idempotency_key) VALUES (?)",
            (delivery.idempotency_key,),
        )

    deliveries = [TransactionalDelivery(path, handler) for _ in range(2)]

    def run(delivery):
        start.wait(timeout=5)
        return delivery.deliver(context, acknowledge)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run, deliveries))

    assert results == [{"winner": 1}, {"winner": 1}]
    assert calls == [context.idempotency_key]
    assert table_count(path, "effects") == 1
    assert table_count(path, "acknowledgements") == 1
    assert table_count(path, "transactional_deliveries") == 1


def test_external_one_argument_handler_is_explicitly_ineligible(tmp_path):
    external_calls = []

    def external_handler(context):
        external_calls.append(context.idempotency_key)

    with pytest.raises(IneligibleHandlerError, match="not eligible"):
        TransactionalDelivery(tmp_path / "delivery.db", external_handler)

    assert external_calls == []
    assert not (tmp_path / "delivery.db").exists()


def test_scheduler_adapter_commits_ack_and_replays_result_after_restart(tmp_path):
    path = tmp_path / "schedule.db"
    scheduler = Scheduler(path)
    task = scheduler.create("test", "do work", RULE)
    create_effect_tables(path)
    contexts = []

    def handler(connection, context):
        contexts.append(context)
        connection.execute(
            "INSERT INTO effects (idempotency_key, value) VALUES (?, 'done')",
            (context.idempotency_key,),
        )
        return {"task_id": context.task.id, "stored": True}

    service = TransactionalSchedulerService(
        scheduler, {"this_session": handler}, clock=lambda: NOW
    )
    records = service.run_once(now=NOW)

    assert len(records) == 1
    assert records[0].status is DeliveryStatus.SUCCEEDED
    assert records[0].acknowledged_at is not None
    assert scheduler.get(task.id).status is TaskStatus.ENDED
    assert [event.action for event in service.audit()] == [
        "discovered",
        "attempt_started",
        "handler_succeeded",
        "acknowledged",
    ]
    key = contexts[0].idempotency_key
    expected = {"task_id": task.id, "stored": True}
    assert service.result(key) == expected
    assert service.db_path == scheduler.db_path

    def unexpected_handler(_connection, _context):
        raise AssertionError("handler repeated after scheduler restart")

    restarted = TransactionalSchedulerService(
        Scheduler(path),
        {"this_session": unexpected_handler},
        clock=lambda: NOW,
    )
    assert restarted.result(key) == expected
    assert restarted.run_once(now=NOW) == []
    assert len(contexts) == 1
    assert table_count(path, "effects") == 1
    assert table_count(path, "acknowledgements") == 0
    assert table_count(path, "transactional_deliveries") == 1


def test_scheduler_adapter_requires_the_same_database(tmp_path):
    scheduler = Scheduler(tmp_path / "schedule.db")

    with pytest.raises(ValueError, match="db_path == scheduler.db_path"):
        TransactionalSchedulerService(
            scheduler,
            db_path=tmp_path / "separate.db",
            clock=lambda: NOW,
        )
