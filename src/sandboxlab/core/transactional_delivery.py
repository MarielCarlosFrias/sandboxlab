"""Atomic SQLite delivery for explicitly compatible handlers.

A compatible handler accepts (sqlite3.Connection, DeliveryContext) and performs
*all* of its side effects through that connection. It must not commit, roll
back, close the connection, or open a different connection for its work. For
those handlers, effects, their JSON result and acknowledgement share one
BEGIN IMMEDIATE transaction and one commit.

This is not an exactly-once mechanism for external effects. Network calls,
filesystem changes, messages and other effects outside that SQLite transaction
are explicitly ineligible; use the at-least-once delivery contract and make
those operations idempotent instead. A signature check cannot prove that a
handler has no external effects, so callers remain responsible for the
compatibility contract.
"""

from __future__ import annotations

import inspect
import json
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Generic, TypeAlias, TypeVar

from .scheduler import (
    RRule,
    ScheduleError,
    ScheduleNotFoundError,
    Scheduler,
    TaskStatus,
)
from .scheduler_service import (
    DeliveryContext,
    DeliveryRecord,
    DeliveryStatus,
    SchedulerService,
)

ResultT = TypeVar("ResultT")
TransactionalHandler: TypeAlias = Callable[
    [sqlite3.Connection, DeliveryContext], ResultT
]
TransactionalAcknowledge: TypeAlias = Callable[
    [sqlite3.Connection, DeliveryContext], None
]


class IneligibleHandlerError(TypeError):
    """Raised when a callable cannot use the transactional handler contract."""


class DeliveryNotFoundError(LookupError):
    """Raised when no committed result exists for an idempotency key."""


def _validate_compatible(
    callback: Callable[..., Any], *, name: str = "handler"
) -> None:
    if not callable(callback):
        raise IneligibleHandlerError(f"{name} must be callable")
    try:
        signature = inspect.signature(callback)
        signature.bind(None, None)
    except (TypeError, ValueError) as exc:
        raise IneligibleHandlerError(
            f"{name} must accept (sqlite3.Connection, DeliveryContext); "
            "one-argument and external-effect handlers are not eligible"
        ) from exc


def _key(context: DeliveryContext) -> str:
    key = context.idempotency_key
    if not isinstance(key, str) or not key:
        raise ValueError("idempotency_key must be a non-empty string")
    return key


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _encode_result(result: ResultT) -> str:
    try:
        return json.dumps(
            result, allow_nan=False, separators=(",", ":"), sort_keys=True
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("handler result must be JSON serializable") from exc


def _ensure_schema(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS transactional_deliveries (
            delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
            idempotency_key TEXT NOT NULL UNIQUE,
            task_id TEXT NOT NULL,
            scheduled_at TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            acknowledged_at TEXT NOT NULL
        )
        """
    )


def _result_row(
    connection: sqlite3.Connection, idempotency_key: str
) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT result_json FROM transactional_deliveries WHERE idempotency_key = ?",
        (idempotency_key,),
    ).fetchone()


def _decode_row(row: sqlite3.Row) -> Any:
    return json.loads(row["result_json"])


class TransactionalDelivery(Generic[ResultT]):
    """Wrap one compatible handler with durable SQLite idempotency.

    Results are JSON values. The value returned on the first call is decoded
    from the same JSON that is persisted, so a replay after restart returns the
    same value and invokes neither the handler nor the acknowledgement.
    """

    def __init__(
        self,
        db_path: str | Path,
        handler: TransactionalHandler[ResultT],
        *,
        timeout: float = 5.0,
    ) -> None:
        _validate_compatible(handler)
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.db_path = Path(db_path)
        self.timeout = float(timeout)
        self._handler = handler
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.db_path, timeout=self.timeout, isolation_level=None
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout = {int(self.timeout * 1000)}")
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
                if connection.in_transaction:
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
            connection.execute("BEGIN IMMEDIATE")
            _ensure_schema(connection)
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def deliver(
        self,
        context: DeliveryContext,
        acknowledge: TransactionalAcknowledge | None = None,
    ) -> ResultT:
        """Commit handler effects, result and optional acknowledgement atomically."""

        key = _key(context)
        if acknowledge is not None:
            _validate_compatible(acknowledge, name="acknowledge")
        with self._transaction() as connection:
            existing = _result_row(connection, key)
            if existing is not None:
                return _decode_row(existing)

            result = self._handler(connection, context)
            if not connection.in_transaction:
                raise IneligibleHandlerError(
                    "handler must leave the SQLite transaction open"
                )
            encoded = _encode_result(result)

            if acknowledge is not None:
                acknowledge(connection, context)
                if not connection.in_transaction:
                    raise IneligibleHandlerError(
                        "acknowledge must leave the SQLite transaction open"
                    )

            timestamp = _now()
            connection.execute(
                """
                INSERT INTO transactional_deliveries (
                    idempotency_key, task_id, scheduled_at, result_json,
                    created_at, acknowledged_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    context.task.id,
                    context.scheduled_at,
                    encoded,
                    timestamp,
                    timestamp,
                ),
            )
            return json.loads(encoded)

    __call__ = deliver

    def result(self, idempotency_key: str) -> ResultT:
        """Return a committed result without invoking the wrapped handler."""

        if not idempotency_key:
            raise ValueError("idempotency_key must be a non-empty string")
        with self._reading() as connection:
            row = _result_row(connection, idempotency_key)
        if row is None:
            raise DeliveryNotFoundError(idempotency_key)
        return _decode_row(row)


class TransactionalSchedulerService(SchedulerService):
    """Adapt compatible handlers to SchedulerService without changing it.

    Scheduler state, service delivery state and handler effects must share the
    scheduler database. The adapter performs scheduler acknowledgement and the
    service's success/ack updates in the handler transaction; the inherited
    polling, retry and dead-letter behavior remains available.
    """

    def __init__(
        self,
        scheduler: Scheduler,
        handlers: Mapping[str, TransactionalHandler[Any]] | None = None,
        *,
        db_path: str | Path | None = None,
        max_attempts: int = 3,
        backoff_base: float = 1.0,
        backoff_factor: float = 2.0,
        poll_interval: float = 1.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if (
            db_path is not None
            and Path(db_path).resolve() != Path(scheduler.db_path).resolve()
        ):
            raise ValueError(
                "transactional delivery requires db_path == scheduler.db_path"
            )
        super().__init__(
            scheduler,
            db_path=scheduler.db_path,
            max_attempts=max_attempts,
            backoff_base=backoff_base,
            backoff_factor=backoff_factor,
            poll_interval=poll_interval,
            clock=clock,
        )
        with self._transaction() as connection:
            _ensure_schema(connection)
        for target, handler in (handlers or {}).items():
            self.register_handler(target, handler)

    def register_handler(self, target: str, handler: TransactionalHandler[Any]) -> None:
        """Register only a two-argument, same-transaction compatible handler."""

        delivery = TransactionalDelivery(self.scheduler.db_path, handler)

        def adapted(context: DeliveryContext) -> Any:
            return delivery.deliver(context, self._acknowledge_transaction)

        super().register_handler(target, adapted)

    def _acknowledge_transaction(
        self, connection: sqlite3.Connection, context: DeliveryContext
    ) -> None:
        row = connection.execute(
            "SELECT * FROM scheduled_tasks WHERE id = ?", (context.task.id,)
        ).fetchone()
        if row is None:
            raise ScheduleNotFoundError(context.task.id)
        if row["next_scheduled_at"] != context.scheduled_at:
            raise ScheduleError("scheduled occurrence changed before acknowledgement")

        scheduled = datetime.fromisoformat(context.scheduled_at)
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        if scheduled > now.astimezone(UTC):
            raise ScheduleError("cannot acknowledge a future occurrence")

        following = RRule.parse(row["rrule"]).next_after(scheduled)
        next_utc = following.utc.isoformat() if following else None
        next_local = following.local.isoformat() if following else None
        status = TaskStatus.ACTIVE if following else TaskStatus.ENDED
        timestamp = now.astimezone(UTC).isoformat()
        connection.execute(
            """
            UPDATE scheduled_tasks
            SET last_delivered_at = ?, next_scheduled_at = ?,
                next_scheduled_local = ?, status = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                context.scheduled_at,
                next_utc,
                next_local,
                status.value,
                timestamp,
                context.task.id,
            ),
        )

        updated = connection.execute(
            """
            UPDATE schedule_deliveries
            SET status = 'succeeded', next_attempt_at = NULL, last_error = NULL,
                acknowledged_at = ?, updated_at = ?
            WHERE idempotency_key = ?
            """,
            (timestamp, timestamp, context.idempotency_key),
        )
        if updated.rowcount != 1:
            raise ScheduleError("missing claimed delivery for transactional commit")
        delivery = connection.execute(
            "SELECT * FROM schedule_deliveries WHERE idempotency_key = ?",
            (context.idempotency_key,),
        ).fetchone()
        assert delivery is not None
        self._append_audit(connection, delivery, "handler_succeeded", timestamp)
        self._append_audit(connection, delivery, "acknowledged", timestamp)

    def _committed_record(self, key: str) -> DeliveryRecord:
        record = self.get_delivery(key)
        if (
            record is None
            or record.status is not DeliveryStatus.SUCCEEDED
            or record.acknowledged_at is None
        ):
            raise RuntimeError("transactional handler did not commit acknowledgement")
        return record

    def _handler_succeeded(
        self, record: DeliveryRecord, now: datetime
    ) -> DeliveryRecord:
        return self._committed_record(record.idempotency_key)

    def _acknowledge(self, record: DeliveryRecord, now: datetime) -> DeliveryRecord:
        return self._committed_record(record.idempotency_key)

    def result(self, idempotency_key: str) -> Any:
        """Read a persisted handler result, including after a service restart."""

        if not idempotency_key:
            raise ValueError("idempotency_key must be a non-empty string")
        with self._reading() as connection:
            row = _result_row(connection, idempotency_key)
        if row is None:
            raise DeliveryNotFoundError(idempotency_key)
        return _decode_row(row)
