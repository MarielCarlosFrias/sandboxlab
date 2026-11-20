"""Durable SQLite-backed jobs, without scheduler or engine integration.

Every operation uses its own connection. Mutations run in immediate
transactions so state changes remain correct across threads and processes.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any


class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


VALID_TRANSITIONS: dict[JobStatus, frozenset[JobStatus]] = {
    JobStatus.QUEUED: frozenset({JobStatus.RUNNING, JobStatus.CANCELLED}),
    JobStatus.RUNNING: frozenset(
        {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED}
    ),
    JobStatus.SUCCEEDED: frozenset(),
    JobStatus.FAILED: frozenset(),
    JobStatus.CANCELLED: frozenset(),
}


class JobError(Exception):
    """Base error for durable job operations."""


class QuotaExceededError(JobError):
    """A configured concurrency/queue limit would be exceeded."""


class JobNotFoundError(JobError, KeyError):
    """The requested job does not exist."""


class InvalidTransitionError(JobError):
    """The requested state transition is not allowed."""

    def __init__(self, job_id: str, current: JobStatus, requested: JobStatus) -> None:
        self.job_id = job_id
        self.current = current
        self.requested = requested
        super().__init__(
            f"job {job_id!r} cannot transition from "
            f"{current.value!r} to {requested.value!r}"
        )


@dataclass(frozen=True, slots=True)
class AuditEvent:
    id: int
    job_id: str
    action: str
    details: dict[str, Any]
    created_at: str
    previous_hash: str
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "job_id": self.job_id,
            "action": self.action,
            "details": self.details,
            "created_at": self.created_at,
            "previous_hash": self.previous_hash,
            "hash": self.hash,
        }


@dataclass(frozen=True, slots=True)
class Job:
    id: str
    profile: str
    status: JobStatus
    request: dict[str, Any]
    report: dict[str, Any] | None
    reason: str | None
    created_at: str
    updated_at: str
    started_at: str | None
    finished_at: str | None

    @property
    def job_id(self) -> str:
        return self.id

    @property
    def request_json(self) -> str:
        return _json_text(self.request)

    @property
    def report_json(self) -> str | None:
        return None if self.report is None else _json_text(self.report)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "profile": self.profile,
            "status": self.status.value,
            "request": self.request,
            "report": self.report,
            "reason": self.reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _json_text(value: Mapping[str, Any]) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _json_object(value: Mapping[str, Any] | str, field: str) -> tuple[str, dict]:
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{field} must be valid JSON") from exc
    elif isinstance(value, Mapping):
        parsed = dict(value)
    else:
        raise TypeError(f"{field} must be a mapping or a JSON object string")
    if not isinstance(parsed, dict):
        raise TypeError(f"{field} must be a JSON object")
    try:
        text = _json_text(parsed)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must contain only valid JSON values") from exc
    # A round trip returns plain JSON values and detaches mutable caller data.
    return text, json.loads(text)


class JobStore:
    """A durable job store rooted at an explicit caller-provided DB path."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        busy_timeout_ms: int = 5_000,
        recover: bool = False,
        max_running: int | None = None,
        max_per_profile: int | None = None,
        max_queued: int | None = None,
    ) -> None:
        if isinstance(busy_timeout_ms, bool) or busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        for name, limit in (
            ("max_running", max_running),
            ("max_per_profile", max_per_profile),
            ("max_queued", max_queued),
        ):
            if limit is not None and (
                isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0
            ):
                raise ValueError(f"{name} must be a positive integer or None")
        self.max_running = max_running
        self.max_per_profile = max_per_profile
        self.max_queued = max_queued
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()
        if recover:
            self.recover_interrupted()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1_000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout = {int(self.busy_timeout_ms)}")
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
            try:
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
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    profile TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN (
                            'queued', 'running', 'succeeded', 'failed', 'cancelled'
                        )
                    ),
                    request_json TEXT NOT NULL,
                    report_json TEXT,
                    reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS jobs_status_profile "
                "ON jobs(status, profile)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    hash TEXT NOT NULL UNIQUE,
                    FOREIGN KEY (job_id) REFERENCES jobs(id)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS audit_job_id ON audit_events(job_id, id)"
            )
            connection.execute("PRAGMA user_version = 2")
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _from_row(row: sqlite3.Row) -> Job:
        return Job(
            id=row["id"],
            profile=row["profile"],
            status=JobStatus(row["status"]),
            request=json.loads(row["request_json"]),
            report=(
                None if row["report_json"] is None else json.loads(row["report_json"])
            ),
            reason=row["reason"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
        )

    @staticmethod
    def _from_audit_row(row: sqlite3.Row) -> AuditEvent:
        return AuditEvent(
            id=row["id"],
            job_id=row["job_id"],
            action=row["action"],
            details=json.loads(row["details_json"]),
            created_at=row["created_at"],
            previous_hash=row["previous_hash"],
            hash=row["hash"],
        )

    @staticmethod
    def _audit_hash(
        job_id: str,
        action: str,
        details: dict[str, Any],
        created_at: str,
        previous: str,
    ) -> str:
        payload = _json_text(
            {
                "job_id": job_id,
                "action": action,
                "details": details,
                "created_at": created_at,
                "previous_hash": previous,
            }
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _append_audit(
        self,
        connection: sqlite3.Connection,
        job_id: str,
        action: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if not action.strip():
            raise ValueError("audit action must not be empty")
        details = dict(details or {})
        row = connection.execute(
            "SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous = row["hash"] if row else "0" * 64
        created_at = _utc_now()
        digest = self._audit_hash(job_id, action, details, created_at, previous)
        connection.execute(
            """
            INSERT INTO audit_events (
                job_id, action, details_json, created_at, previous_hash, hash
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (job_id, action, _json_text(details), created_at, previous, digest),
        )

    def audit(self, job_id: str | None = None) -> list[AuditEvent]:
        with self._reading() as connection:
            if job_id is None:
                rows = connection.execute(
                    "SELECT * FROM audit_events ORDER BY id"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM audit_events WHERE job_id = ? ORDER BY id",
                    (job_id,),
                ).fetchall()
        return [self._from_audit_row(row) for row in rows]

    def verify_audit(self) -> bool:
        previous = "0" * 64
        for event in self.audit():
            if event.previous_hash != previous:
                return False
            expected = self._audit_hash(
                event.job_id,
                event.action,
                event.details,
                event.created_at,
                event.previous_hash,
            )
            if event.hash != expected:
                return False
            previous = event.hash
        return True

    def _assert_can_run(self, connection: sqlite3.Connection, job: Job) -> None:
        if self.max_running is not None:
            count = connection.execute(
                "SELECT COUNT(*) FROM jobs WHERE status = 'running'"
            ).fetchone()[0]
            if count >= self.max_running:
                raise QuotaExceededError(f"global running limit reached: {count}")
        if self.max_per_profile is not None:
            count = connection.execute(
                "SELECT COUNT(*) FROM jobs WHERE status = 'running' AND profile = ?",
                (job.profile,),
            ).fetchone()[0]
            if count >= self.max_per_profile:
                raise QuotaExceededError(
                    f"running limit reached for profile {job.profile!r}: {count}"
                )

    @staticmethod
    def _get(connection: sqlite3.Connection, job_id: str) -> Job:
        row = connection.execute(
            "SELECT * FROM jobs WHERE id = ?", (job_id,)
        ).fetchone()
        if row is None:
            raise JobNotFoundError(job_id)
        return JobStore._from_row(row)

    def create(self, request: Mapping[str, Any] | str, *, profile: str) -> Job:
        profile = profile.strip()
        if not profile:
            raise ValueError("profile must not be empty")
        request_json, _ = _json_object(request, "request")
        job_id = uuid.uuid4().hex
        now = _utc_now()
        with self._transaction() as connection:
            if self.max_queued is not None:
                queued = connection.execute(
                    "SELECT COUNT(*) FROM jobs WHERE status = 'queued'"
                ).fetchone()[0]
                if queued >= self.max_queued:
                    raise QuotaExceededError(f"global queued limit reached: {queued}")
            connection.execute(
                """
                INSERT INTO jobs (
                    id, profile, status, request_json, created_at, updated_at
                ) VALUES (?, ?, 'queued', ?, ?, ?)
                """,
                (job_id, profile, request_json, now, now),
            )
            self._append_audit(connection, job_id, "created", {"profile": profile})
            return self._get(connection, job_id)

    def get(self, job_id: str) -> Job:
        with self._reading() as connection:
            return self._get(connection, job_id)

    def list(
        self,
        *,
        status: JobStatus | str | None = None,
        profile: str | None = None,
        limit: int | None = None,
    ) -> list[Job]:
        clauses: list[str] = []
        parameters: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            parameters.append(JobStatus(status).value)
        if profile is not None:
            clauses.append("profile = ?")
            parameters.append(profile)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        if limit is not None:
            if isinstance(limit, bool) or limit <= 0:
                raise ValueError("limit must be a positive integer")
            limit_sql = " LIMIT ?"
            parameters.append(limit)
        else:
            limit_sql = ""
        with self._reading() as connection:
            rows = connection.execute(
                f"SELECT * FROM jobs{where} "
                f"ORDER BY created_at DESC, rowid DESC{limit_sql}",
                parameters,
            ).fetchall()
        return [self._from_row(row) for row in rows]

    def transition(
        self,
        job_id: str,
        status: JobStatus | str,
        *,
        report: Mapping[str, Any] | str | None = None,
        reason: str | None = None,
    ) -> Job:
        requested = JobStatus(status)
        report_json = None if report is None else _json_object(report, "report")[0]
        if report_json is not None and requested not in {
            JobStatus.SUCCEEDED,
            JobStatus.FAILED,
        }:
            raise ValueError("report is only valid for succeeded or failed jobs")
        now = _utc_now()
        with self._transaction() as connection:
            current = self._get(connection, job_id)
            if requested not in VALID_TRANSITIONS[current.status]:
                raise InvalidTransitionError(job_id, current.status, requested)
            if requested is JobStatus.RUNNING:
                self._assert_can_run(connection, current)
            started_at = now if requested is JobStatus.RUNNING else current.started_at
            finished_at = (
                now
                if requested
                in {JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED}
                else None
            )
            connection.execute(
                """
                UPDATE jobs
                SET status = ?, report_json = ?, reason = ?, updated_at = ?,
                    started_at = ?, finished_at = ?
                WHERE id = ?
                """,
                (
                    requested.value,
                    report_json,
                    reason,
                    now,
                    started_at,
                    finished_at,
                    job_id,
                ),
            )
            self._append_audit(
                connection,
                job_id,
                "transition",
                {"from": current.status.value, "to": requested.value, "reason": reason},
            )
            return self._get(connection, job_id)

    def cancel(self, job_id: str, *, reason: str = "cancelled by caller") -> Job:
        # One transaction covers both the idempotency check and the transition.
        return self._cancel_current(job_id, reason)

    def _cancel_current(self, job_id: str, reason: str) -> Job:
        now = _utc_now()
        with self._transaction() as connection:
            current = self._get(connection, job_id)
            if current.status is JobStatus.CANCELLED:
                return current
            if JobStatus.CANCELLED not in VALID_TRANSITIONS[current.status]:
                raise InvalidTransitionError(
                    job_id, current.status, JobStatus.CANCELLED
                )
            connection.execute(
                """
                UPDATE jobs
                SET status = 'cancelled', reason = ?, updated_at = ?,
                    finished_at = ?
                WHERE id = ?
                """,
                (reason, now, now, job_id),
            )
            self._append_audit(connection, job_id, "cancelled", {"reason": reason})
            return self._get(connection, job_id)

    def recover_interrupted(
        self, *, reason: str = "interrupted: process restarted"
    ) -> list[Job]:
        """Fail jobs left running by a previous process; queued jobs remain."""
        if not reason.strip():
            raise ValueError("recovery reason must not be empty")
        now = _utc_now()
        with self._transaction() as connection:
            ids = [
                row["id"]
                for row in connection.execute(
                    "SELECT id FROM jobs WHERE status = 'running' "
                    "ORDER BY created_at, rowid"
                ).fetchall()
            ]
            for job_id in ids:
                connection.execute(
                    """
                    UPDATE jobs
                    SET status = 'failed', reason = ?, updated_at = ?,
                        finished_at = ?
                    WHERE id = ?
                    """,
                    (reason, now, now, job_id),
                )
                self._append_audit(connection, job_id, "recovered", {"reason": reason})
            return [self._get(connection, job_id) for job_id in ids]

    def recover_running(
        self, *, reason: str = "interrupted: process restarted"
    ) -> list[Job]:
        return self.recover_interrupted(reason=reason)
