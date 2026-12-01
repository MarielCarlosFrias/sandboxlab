"""Reliable, explicit delivery of occurrences produced by Scheduler.

Delivery is **at-least-once**, never exactly-once. A crash after a handler's
side effect but before its success is recorded (or before the occurrence is
acknowledged) can invoke the handler again. Handlers that perform non-
idempotent work must deduplicate with DeliveryContext.idempotency_key.

The scheduler remains the source of truth for tasks and occurrences. Delivery
attempts and their audit trail live in a separate SQLite database, by default
schedule-deliveries.db next to the scheduler database.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any

from .scheduler import (
    Occurrence,
    ScheduledOccurrence,
    ScheduledTask,
    ScheduleError,
    Scheduler,
    TaskStatus,
)
from .subagents import Subagent, SubagentNotFoundError, SubagentRegistry

_TARGETS = frozenset({"this_session", "new_once", "new"})
_DEFAULT_AUDIT_DB = "schedule-deliveries.db"


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat()


def _parse_time(value: str) -> datetime:
    return _utc(datetime.fromisoformat(value))


def idempotency_key(task_id: str, scheduled_at: str | datetime) -> str:
    """Return the stable key for one task occurrence.

    The ISO timestamp is exactly the scheduledAt value supplied by the
    scheduler when a string is passed. Datetimes are normalized to UTC.
    """

    scheduled = (
        _iso(scheduled_at) if isinstance(scheduled_at, datetime) else scheduled_at
    )
    return f"{task_id}:{scheduled}"


class DeliveryStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    DEAD_LETTER = "dead_letter"


@dataclass(frozen=True, slots=True)
class DeliveryContext:
    """The explicit input passed to a target handler."""

    task: ScheduledTask
    occurrence: Occurrence
    idempotency_key: str
    attempt: int

    @property
    def scheduled_at(self) -> str:
        return self.occurrence.utc.isoformat()


@dataclass(frozen=True, slots=True)
class DeliveryRecord:
    idempotency_key: str
    task_id: str
    scheduled_at: str
    target: str
    status: DeliveryStatus
    attempts: int
    next_attempt_at: str | None
    last_error: str | None
    created_at: str
    updated_at: str
    acknowledged_at: str | None


@dataclass(frozen=True, slots=True)
class DeliveryAuditEvent:
    id: int
    idempotency_key: str
    task_id: str
    scheduled_at: str
    action: str
    attempt: int
    details: dict[str, Any]
    created_at: str


DeliveryHandler = Callable[[DeliveryContext], Any]
WorkerFactory = Callable[[], Callable[[Subagent], Any]]


class SubagentRegistryAdapter:
    """Adapt scheduled delivery to SubagentRegistry without LLM calls.

    Without a worker factory, agent must explicitly name the prompt recipient.
    With a factory, one deterministically named subagent is created per
    idempotency key and the supplied worker is registered. The caller owns the
    worker implementation; this adapter never invokes an LLM itself.
    """

    def __init__(
        self,
        registry: SubagentRegistry,
        *,
        agent: str | None = None,
        worker_factory: WorkerFactory | None = None,
    ) -> None:
        self.registry = registry
        self.agent = agent
        self.worker_factory = worker_factory

    def __call__(self, delivery: DeliveryContext) -> str:
        if self.worker_factory is None:
            if self.agent is None:
                raise ValueError("agent is required without a worker factory")
            return self.registry.send_message(self.agent, delivery.task.prompt)

        digest = hashlib.sha256(delivery.idempotency_key.encode("utf-8")).hexdigest()
        name = f"scheduled-{digest[:22]}"
        try:
            self.registry.get(name)
        except SubagentNotFoundError:
            self.registry.create(
                name,
                delivery.task.title,
                worker=self.worker_factory(),
            )
        return self.registry.send_message(name, delivery.task.prompt)


class SchedulerService:
    """Poll a Scheduler and dispatch only to explicitly registered targets.

    run_once is synchronous and is sufficient for callers that already own an
    event loop. start optionally creates a background thread which uses a
    threading.Event for prompt, interruptible waiting and shutdown.

    A handler succeeds by returning normally and fails by raising an exception.
    Acknowledge happens only after success. Failed attempts are persisted with
    exponential backoff; after max_attempts the delivery is dead-lettered and
    its task is paused without acknowledging or advancing the occurrence.
    """

    def __init__(
        self,
        scheduler: Scheduler,
        handlers: Mapping[str, DeliveryHandler] | None = None,
        *,
        db_path: str | Path | None = None,
        max_attempts: int = 3,
        backoff_base: float = 1.0,
        backoff_factor: float = 2.0,
        poll_interval: float = 1.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or max_attempts <= 0
        ):
            raise ValueError("max_attempts must be a positive integer")
        if backoff_base < 0:
            raise ValueError("backoff_base must be non-negative")
        if backoff_factor < 1:
            raise ValueError("backoff_factor must be at least 1")
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")

        self.scheduler = scheduler
        self.db_path = (
            Path(db_path)
            if db_path is not None
            else Path(scheduler.db_path).with_name(_DEFAULT_AUDIT_DB)
        )
        self.max_attempts = max_attempts
        self.backoff_base = float(backoff_base)
        self.backoff_factor = float(backoff_factor)
        self.poll_interval = float(poll_interval)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._handlers: dict[str, DeliveryHandler] = {}
        self._handlers_lock = threading.RLock()
        self._run_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_background_error: Exception | None = None

        for target, handler in (handlers or {}).items():
            self.register_handler(target, handler)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()
        self.recover()

    @property
    def delivery_db_path(self) -> Path:
        """Path of the separate delivery/audit database."""

        return self.db_path

    @property
    def registered_targets(self) -> tuple[str, ...]:
        with self._handlers_lock:
            return tuple(sorted(self._handlers))

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def register_handler(self, target: str, handler: DeliveryHandler) -> None:
        """Register or replace the handler for one explicit scheduler target."""

        if target not in _TARGETS:
            raise ValueError(f"invalid scheduler target: {target!r}")
        if not callable(handler):
            raise TypeError("handler must be callable")
        with self._handlers_lock:
            self._handlers[target] = handler

    def unregister_handler(self, target: str) -> None:
        with self._handlers_lock:
            self._handlers.pop(target, None)

    def _handler_for(self, target: str) -> DeliveryHandler | None:
        with self._handlers_lock:
            return self._handlers.get(target)

    def _has_handlers(self) -> bool:
        with self._handlers_lock:
            return bool(self._handlers)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.rollback()
                raise
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def _reading(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS schedule_deliveries (
                    idempotency_key TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    scheduled_at TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('pending', 'running', 'succeeded', 'dead_letter')
                    ),
                    attempts INTEGER NOT NULL,
                    next_attempt_at TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    acknowledged_at TEXT,
                    UNIQUE (task_id, scheduled_at)
                );
                CREATE INDEX IF NOT EXISTS schedule_delivery_state
                    ON schedule_deliveries(status, next_attempt_at);
                CREATE TABLE IF NOT EXISTS schedule_delivery_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    scheduled_at TEXT NOT NULL,
                    action TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (idempotency_key)
                        REFERENCES schedule_deliveries(idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS schedule_delivery_audit_key
                    ON schedule_delivery_audit(idempotency_key, id);
                """
            )
        finally:
            connection.close()

    @staticmethod
    def _record_from_row(row: sqlite3.Row) -> DeliveryRecord:
        return DeliveryRecord(
            idempotency_key=row["idempotency_key"],
            task_id=row["task_id"],
            scheduled_at=row["scheduled_at"],
            target=row["target"],
            status=DeliveryStatus(row["status"]),
            attempts=row["attempts"],
            next_attempt_at=row["next_attempt_at"],
            last_error=row["last_error"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            acknowledged_at=row["acknowledged_at"],
        )

    @staticmethod
    def _get_row(connection: sqlite3.Connection, key: str) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM schedule_deliveries WHERE idempotency_key = ?", (key,)
        ).fetchone()

    def get_delivery(self, key: str) -> DeliveryRecord | None:
        with self._reading() as connection:
            row = self._get_row(connection, key)
        return None if row is None else self._record_from_row(row)

    def list_deliveries(
        self, *, status: DeliveryStatus | str | None = None
    ) -> list[DeliveryRecord]:
        parameters: tuple[str, ...] = ()
        where = ""
        if status is not None:
            where = " WHERE status = ?"
            parameters = (DeliveryStatus(status).value,)
        with self._reading() as connection:
            rows = connection.execute(
                "SELECT * FROM schedule_deliveries"
                f"{where} ORDER BY created_at, idempotency_key",
                parameters,
            ).fetchall()
        return [self._record_from_row(row) for row in rows]

    def audit(self, key: str | None = None) -> list[DeliveryAuditEvent]:
        query = "SELECT * FROM schedule_delivery_audit"
        parameters: tuple[str, ...] = ()
        if key is not None:
            query += " WHERE idempotency_key = ?"
            parameters = (key,)
        query += " ORDER BY id"
        with self._reading() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [
            DeliveryAuditEvent(
                id=row["id"],
                idempotency_key=row["idempotency_key"],
                task_id=row["task_id"],
                scheduled_at=row["scheduled_at"],
                action=row["action"],
                attempt=row["attempt"],
                details=json.loads(row["details_json"]),
                created_at=row["created_at"],
            )
            for row in rows
        ]

    @staticmethod
    def _append_audit(
        connection: sqlite3.Connection,
        row: sqlite3.Row,
        action: str,
        created_at: str,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        connection.execute(
            """
            INSERT INTO schedule_delivery_audit (
                idempotency_key, task_id, scheduled_at, action, attempt,
                details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row["idempotency_key"],
                row["task_id"],
                row["scheduled_at"],
                action,
                row["attempts"],
                json.dumps(dict(details or {}), sort_keys=True),
                created_at,
            ),
        )

    def recover(self) -> list[DeliveryRecord]:
        """Recover attempts left running by an interrupted process.

        Recovered deliveries keep their attempt count and stable key. Those
        already at the attempt limit become dead letters instead of exceeding
        that limit. Existing dead letters are also kept paused.
        """

        now = _iso(self._clock())
        recovered_keys: list[str] = []
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT * FROM schedule_deliveries WHERE status = 'running' "
                "ORDER BY created_at, idempotency_key"
            ).fetchall()
            for row in rows:
                key = row["idempotency_key"]
                recovered_keys.append(key)
                exhausted = row["attempts"] >= self.max_attempts
                status = "dead_letter" if exhausted else "pending"
                error = "interrupted: scheduler service restarted"
                connection.execute(
                    """
                    UPDATE schedule_deliveries
                    SET status = ?, next_attempt_at = ?, last_error = ?,
                        updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (status, None if exhausted else now, error, now, key),
                )
                current = self._get_row(connection, key)
                assert current is not None
                self._append_audit(
                    connection,
                    current,
                    "dead_letter" if exhausted else "recovered",
                    now,
                    details={"reason": error},
                )
        self._pause_dead_letters(now)
        return [
            record
            for key in recovered_keys
            if (record := self.get_delivery(key)) is not None
        ]

    def _pause_dead_letters(self, now: str) -> None:
        with self._reading() as connection:
            keys = [
                row["idempotency_key"]
                for row in connection.execute(
                    "SELECT idempotency_key FROM schedule_deliveries "
                    "WHERE status = 'dead_letter'"
                ).fetchall()
            ]
        for key in keys:
            record = self.get_delivery(key)
            if record is not None:
                self._pause_task(record, now)

    def _pause_task(self, record: DeliveryRecord, now: str) -> None:
        try:
            task = self.scheduler.get(record.task_id)
            if task.status is TaskStatus.ACTIVE:
                self.scheduler.pause(task.id)
        except ScheduleError as exc:
            with self._transaction() as connection:
                row = self._get_row(connection, record.idempotency_key)
                if row is not None:
                    self._append_audit(
                        connection,
                        row,
                        "pause_failed",
                        now,
                        details={"error": str(exc)},
                    )
            return
        if task.status is TaskStatus.ACTIVE:
            with self._transaction() as connection:
                row = self._get_row(connection, record.idempotency_key)
                if row is not None:
                    self._append_audit(connection, row, "task_paused", now)

    def _claim(
        self, scheduled: ScheduledOccurrence, now: datetime
    ) -> tuple[DeliveryContext, DeliveryRecord] | DeliveryRecord | None:
        task = scheduled.task
        scheduled_at = scheduled.occurrence.utc.isoformat()
        key = idempotency_key(task.id, scheduled_at)
        timestamp = _iso(now)
        with self._transaction() as connection:
            row = self._get_row(connection, key)
            if row is None:
                connection.execute(
                    """
                    INSERT INTO schedule_deliveries (
                        idempotency_key, task_id, scheduled_at, target, status,
                        attempts, next_attempt_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?)
                    """,
                    (
                        key,
                        task.id,
                        scheduled_at,
                        task.target,
                        timestamp,
                        timestamp,
                        timestamp,
                    ),
                )
                row = self._get_row(connection, key)
                assert row is not None
                self._append_audit(connection, row, "discovered", timestamp)

            if row["status"] in {"succeeded", "dead_letter", "running"}:
                return self._record_from_row(row)
            if (
                row["next_attempt_at"] is not None
                and _parse_time(row["next_attempt_at"]) > now
            ):
                return None
            if row["attempts"] >= self.max_attempts:
                connection.execute(
                    """
                    UPDATE schedule_deliveries
                    SET status = 'dead_letter', next_attempt_at = NULL,
                        updated_at = ? WHERE idempotency_key = ?
                    """,
                    (timestamp, key),
                )
                row = self._get_row(connection, key)
                assert row is not None
                self._append_audit(connection, row, "dead_letter", timestamp)
                return self._record_from_row(row)

            attempts = row["attempts"] + 1
            connection.execute(
                """
                UPDATE schedule_deliveries
                SET status = 'running', attempts = ?, next_attempt_at = NULL,
                    updated_at = ? WHERE idempotency_key = ?
                """,
                (attempts, timestamp, key),
            )
            row = self._get_row(connection, key)
            assert row is not None
            self._append_audit(connection, row, "attempt_started", timestamp)
            record = self._record_from_row(row)

        context = DeliveryContext(
            task=task,
            occurrence=scheduled.occurrence,
            idempotency_key=key,
            attempt=attempts,
        )
        return context, record

    def _failed(
        self, record: DeliveryRecord, exc: Exception, now: datetime
    ) -> DeliveryRecord:
        timestamp = _iso(now)
        exhausted = record.attempts >= self.max_attempts
        delay = self.backoff_base * self.backoff_factor ** (record.attempts - 1)
        next_attempt = None if exhausted else _iso(now + timedelta(seconds=delay))
        error = f"{type(exc).__name__}: {exc}"
        status = "dead_letter" if exhausted else "pending"
        with self._transaction() as connection:
            connection.execute(
                """
                UPDATE schedule_deliveries
                SET status = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (
                    status,
                    next_attempt,
                    error,
                    timestamp,
                    record.idempotency_key,
                ),
            )
            row = self._get_row(connection, record.idempotency_key)
            assert row is not None
            self._append_audit(
                connection,
                row,
                "dead_letter" if exhausted else "retry_scheduled",
                timestamp,
                details={"error": error, "next_attempt_at": next_attempt},
            )
            result = self._record_from_row(row)
        if exhausted:
            self._pause_task(result, timestamp)
        return result

    def _handler_succeeded(
        self, record: DeliveryRecord, now: datetime
    ) -> DeliveryRecord:
        timestamp = _iso(now)
        with self._transaction() as connection:
            connection.execute(
                """
                UPDATE schedule_deliveries
                SET status = 'succeeded', next_attempt_at = NULL,
                    last_error = NULL, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (timestamp, record.idempotency_key),
            )
            row = self._get_row(connection, record.idempotency_key)
            assert row is not None
            self._append_audit(connection, row, "handler_succeeded", timestamp)
            return self._record_from_row(row)

    def _acknowledge(self, record: DeliveryRecord, now: datetime) -> DeliveryRecord:
        if record.acknowledged_at is not None:
            return record
        timestamp = _iso(now)
        try:
            self.scheduler.acknowledge(record.task_id)
        except Exception as exc:  # noqa: BLE001 -- retry ack sem repetir handler
            error = f"{type(exc).__name__}: {exc}"
            with self._transaction() as connection:
                connection.execute(
                    """
                    UPDATE schedule_deliveries
                    SET last_error = ?, updated_at = ? WHERE idempotency_key = ?
                    """,
                    (error, timestamp, record.idempotency_key),
                )
                row = self._get_row(connection, record.idempotency_key)
                assert row is not None
                self._append_audit(
                    connection,
                    row,
                    "acknowledge_failed",
                    timestamp,
                    details={"error": error},
                )
                return self._record_from_row(row)

        with self._transaction() as connection:
            connection.execute(
                """
                UPDATE schedule_deliveries
                SET acknowledged_at = ?, last_error = NULL, updated_at = ?
                WHERE idempotency_key = ?
                """,
                (timestamp, timestamp, record.idempotency_key),
            )
            row = self._get_row(connection, record.idempotency_key)
            assert row is not None
            self._append_audit(connection, row, "acknowledged", timestamp)
            return self._record_from_row(row)

    def run_once(self, *, now: datetime | None = None) -> list[DeliveryRecord]:
        """Poll and process currently eligible occurrences in one pass.

        Backoff never sleeps the caller: an occurrence is skipped until its
        persisted next_attempt_at. The return value contains only records for
        which an attempt or post-success acknowledge was performed.
        """

        if not self._has_handlers():
            return []
        current = _utc(now) if now is not None else _utc(self._clock())
        results: list[DeliveryRecord] = []
        with self._run_lock:
            for scheduled in self.scheduler.poll(now=current):
                handler = self._handler_for(scheduled.task.target)
                if handler is None:
                    continue
                claimed = self._claim(scheduled, current)
                if claimed is None:
                    continue
                if isinstance(claimed, DeliveryRecord):
                    if claimed.status is DeliveryStatus.SUCCEEDED:
                        results.append(self._acknowledge(claimed, current))
                    elif claimed.status is DeliveryStatus.DEAD_LETTER:
                        self._pause_task(claimed, _iso(current))
                    continue

                context, record = claimed
                try:
                    handler(context)
                except Exception as exc:  # noqa: BLE001 -- fronteira do handler
                    results.append(self._failed(record, exc, current))
                    continue
                succeeded = self._handler_succeeded(record, current)
                results.append(self._acknowledge(succeeded, current))
        return results

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_once()
                self.last_background_error = None
            except Exception as exc:  # noqa: BLE001 -- erro de fundo observável
                self.last_background_error = exc
            self._stop_event.wait(self.poll_interval)

    def start(self) -> threading.Thread:
        """Start the optional daemon thread; repeated calls are idempotent."""

        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                return self._thread
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="sandboxlab-scheduler",
                daemon=True,
            )
            self._thread.start()
            return self._thread

    def stop(self, timeout: float | None = 5.0) -> None:
        """Signal shutdown and wait for the optional thread to finish."""

        self._stop_event.set()
        with self._lifecycle_lock:
            thread = self._thread
        if thread is None or thread is threading.current_thread():
            return
        thread.join(timeout)
        if thread.is_alive():
            raise TimeoutError("scheduler service thread did not stop")
        with self._lifecycle_lock:
            if self._thread is thread:
                self._thread = None
