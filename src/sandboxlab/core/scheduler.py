"""Persistent scheduled tasks with explicit poll/acknowledge semantics."""

from __future__ import annotations

import calendar
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

_WEEKDAYS = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}
_FREQS = {"MINUTELY", "HOURLY", "DAILY", "WEEKLY", "MONTHLY", "YEARLY"}
_TARGETS = {"this_session", "new_once", "new"}


class ScheduleError(Exception):
    pass


class ScheduleNotFoundError(ScheduleError, KeyError):
    pass


class TaskStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    ENDED = "ended"


@dataclass(frozen=True)
class Occurrence:
    local: datetime
    zone: str

    @property
    def utc(self) -> datetime:
        return self.local.astimezone(UTC)

    def to_dict(self) -> dict[str, str]:
        return {
            "scheduledAt": self.utc.isoformat(),
            "scheduledAtLocal": self.local.isoformat(),
            "timeZone": self.zone,
        }


def _dt(value: str, zone: str | None = None) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if zone:
        return parsed.replace(tzinfo=ZoneInfo(zone))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _localize(day: datetime, zone: str) -> Occurrence | None:
    naive = day.replace(tzinfo=None)
    aware = naive.replace(tzinfo=ZoneInfo(zone), fold=0)
    roundtrip = aware.astimezone(UTC).astimezone(aware.tzinfo).replace(tzinfo=None)
    if roundtrip != naive:
        return None
    return Occurrence(aware, zone)


def _parse_start(value: str) -> tuple[datetime, str]:
    if value.startswith("DTSTART;TZID="):
        zone, raw = value.removeprefix("DTSTART;TZID=").split(":", 1)
        ZoneInfo(zone)
        return _dt(raw, zone), zone
    if value.startswith("DTSTART:"):
        return _dt(value.removeprefix("DTSTART:")), "UTC"
    raise ScheduleError("DTSTART must use Z or TZID")


def _ints(
    value: str, low: int, high: int, *, allow_zero: bool = True
) -> tuple[int, ...]:
    result = []
    for item in value.split(","):
        try:
            number = int(item)
        except ValueError as exc:
            raise ScheduleError(f"invalid integer list: {value!r}") from exc
        if number < low or number > high or (not allow_zero and number == 0):
            raise ScheduleError(f"value out of range: {number}")
        result.append(number)
    return tuple(result)


def _days(value: str) -> tuple[tuple[int, int | None], ...]:
    result = []
    for item in value.split(","):
        if len(item) < 2 or item[-2:] not in _WEEKDAYS:
            raise ScheduleError(f"invalid BYDAY: {item!r}")
        prefix = item[:-2]
        if not prefix:
            result.append((_WEEKDAYS[item[-2:]], None))
            continue
        try:
            ordinal = int(prefix)
        except ValueError as exc:
            raise ScheduleError(f"invalid BYDAY ordinal: {item!r}") from exc
        if ordinal == 0 or abs(ordinal) > 5:
            raise ScheduleError(f"invalid BYDAY ordinal: {item!r}")
        result.append((_WEEKDAYS[item[-2:]], ordinal))
    return tuple(result)


@dataclass(frozen=True)
class RRule:
    start: datetime
    zone: str
    freq: str
    interval: int = 1
    count: int | None = None
    until: datetime | None = None
    byhour: tuple[int, ...] = ()
    byminute: tuple[int, ...] = ()
    bysecond: tuple[int, ...] = ()
    byday: tuple[tuple[int, int | None], ...] = ()
    bymonthday: tuple[int, ...] = ()
    byweekno: tuple[int, ...] = ()
    byyearday: tuple[int, ...] = ()
    bysetpos: tuple[int, ...] = ()

    @classmethod
    def parse(cls, text: str) -> RRule:
        lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
        if len(lines) != 2:
            raise ScheduleError("expected DTSTART and RRULE lines")
        start, zone = _parse_start(lines[0])
        if not lines[1].startswith("RRULE:"):
            raise ScheduleError("missing RRULE")
        values: dict[str, Any] = {}
        for part in lines[1].removeprefix("RRULE:").split(";"):
            if not part or "=" not in part:
                raise ScheduleError(f"invalid RRULE part: {part!r}")
            key, value = part.split("=", 1)
            if key in values:
                raise ScheduleError(f"duplicate RRULE key: {key}")
            values[key] = value
        freq = values.pop("FREQ", None)
        if freq not in _FREQS:
            raise ScheduleError(f"unsupported FREQ: {freq!r}")
        try:
            interval = int(values.pop("INTERVAL", 1))
        except ValueError as exc:
            raise ScheduleError("INTERVAL must be an integer") from exc
        if interval <= 0:
            raise ScheduleError("INTERVAL must be positive")
        count = values.pop("COUNT", None)
        if count is not None:
            try:
                count = int(count)
            except ValueError as exc:
                raise ScheduleError("COUNT must be an integer") from exc
            if not 1 <= count <= 1000:
                raise ScheduleError("COUNT must be between 1 and 1000")
        until = values.pop("UNTIL", None)
        until_dt = _dt(until).astimezone(UTC) if until else None
        byhour = _ints(values.pop("BYHOUR", ""), 0, 23) if "BYHOUR" in values else ()
        byminute = (
            _ints(values.pop("BYMINUTE", ""), 0, 59) if "BYMINUTE" in values else ()
        )
        bysecond = (
            _ints(values.pop("BYSECOND", ""), 0, 59) if "BYSECOND" in values else ()
        )
        byday = _days(values.pop("BYDAY")) if "BYDAY" in values else ()
        bymonthday = (
            _ints(values.pop("BYMONTHDAY"), -31, 31, allow_zero=False)
            if "BYMONTHDAY" in values
            else ()
        )
        byweekno = (
            _ints(values.pop("BYWEEKNO"), -53, 53, allow_zero=False)
            if "BYWEEKNO" in values
            else ()
        )
        byyearday = (
            _ints(values.pop("BYYEARDAY"), -366, 366, allow_zero=False)
            if "BYYEARDAY" in values
            else ()
        )
        bysetpos = (
            _ints(values.pop("BYSETPOS"), -31, 31, allow_zero=False)
            if "BYSETPOS" in values
            else ()
        )
        if values:
            raise ScheduleError(f"unsupported RRULE keys: {sorted(values)}")
        if freq in ("MINUTELY", "HOURLY") and any(
            (
                byhour,
                byminute,
                bysecond,
                byday,
                bymonthday,
                byweekno,
                byyearday,
                bysetpos,
            )
        ):
            raise ScheduleError("MINUTELY and HOURLY accept no BY parts")
        if byweekno and freq != "YEARLY":
            raise ScheduleError("BYWEEKNO requires YEARLY")
        if byyearday and freq != "YEARLY":
            raise ScheduleError("BYYEARDAY requires YEARLY")
        if bymonthday and freq not in ("MONTHLY", "YEARLY"):
            raise ScheduleError("BYMONTHDAY requires MONTHLY or YEARLY")
        if bysetpos and freq not in ("MONTHLY", "YEARLY"):
            raise ScheduleError("BYSETPOS requires MONTHLY or YEARLY")
        if any(ordinal is not None for _, ordinal in byday) and freq not in (
            "MONTHLY",
            "YEARLY",
        ):
            raise ScheduleError("ordinal BYDAY requires MONTHLY or YEARLY")
        if byweekno and any(ordinal is not None for _, ordinal in byday):
            raise ScheduleError("ordinal BYDAY cannot combine with BYWEEKNO")
        return cls(
            start=start,
            zone=zone,
            freq=freq,
            interval=interval,
            count=count,
            until=until_dt,
            byhour=byhour,
            byminute=byminute,
            bysecond=bysecond,
            byday=byday,
            bymonthday=bymonthday,
            byweekno=byweekno,
            byyearday=byyearday,
            bysetpos=bysetpos,
        )

    def _times(self, day: datetime) -> list[datetime]:
        hours = self.byhour or (self.start.hour,)
        minutes = self.byminute or (self.start.minute,)
        seconds = self.bysecond or (self.start.second,)
        return [
            day.replace(hour=h, minute=m, second=s)
            for h in hours
            for m in minutes
            for s in seconds
        ]

    def _matches_day(self, day: datetime) -> bool:
        if self.byday and day.weekday() not in {weekday for weekday, _ in self.byday}:
            return False
        if self.bymonthday and not _monthday_match(day, self.bymonthday):
            return False
        if self.byyearday and not _yearday_match(day, self.byyearday):
            return False
        if self.byweekno:
            week = day.isocalendar().week
            weeks_in_year = datetime(day.year, 12, 28).isocalendar().week
            valid_weeks = {
                value if value > 0 else weeks_in_year + value + 1
                for value in self.byweekno
            }
            if week not in valid_weeks:
                return False
        return True

    def _period_days(self, start: datetime, freq: str) -> Iterator[list[datetime]]:
        if freq == "DAILY":
            current = start
            while True:
                yield self._times(current) if self._matches_day(current) else []
                current += timedelta(days=self.interval)
        elif freq == "WEEKLY":
            monday = self.start.replace(tzinfo=None) - timedelta(
                days=self.start.weekday()
            )
            while True:
                days = [monday + timedelta(days=i) for i in range(7)]
                yield [
                    time
                    for day in days
                    for time in self._times(day)
                    if self._matches_day(day)
                ]
                monday += timedelta(weeks=self.interval)
        elif freq == "MONTHLY":
            year, month = self.start.year, self.start.month
            while True:
                days = _month_days(year, month, self.byday)
                yield [
                    time
                    for day in days
                    for time in self._times(day)
                    if self._matches_day(day)
                ]
                year, month = (year + (month == 12), 1 if month == 12 else month + 1)
                if (
                    year - self.start.year
                ) * 12 + month - self.start.month >= self.interval:
                    for _ in range(self.interval - 1):
                        year, month = (
                            year + (month == 12),
                            1 if month == 12 else month + 1,
                        )
        else:  # YEARLY
            year = self.start.year
            while True:
                days = _year_days(year, self.byday)
                yield [
                    time
                    for day in days
                    for time in self._times(day)
                    if self._matches_day(day)
                ]
                year += self.interval

    def _occurrences(self, after: datetime) -> Iterator[Occurrence]:
        if after.tzinfo is not None:
            after = after.astimezone(ZoneInfo(self.zone)).replace(tzinfo=None)
        if self.freq in ("MINUTELY", "HOURLY"):
            delta = (
                timedelta(minutes=self.interval)
                if self.freq == "MINUTELY"
                else timedelta(hours=self.interval)
            )
            current = self.start.replace(tzinfo=None)
            while current <= after:
                current += delta
            while True:
                if current > after:
                    localized = _localize(current, self.zone)
                    if localized is not None:
                        yield localized
                current += delta
        else:
            for period, days in enumerate(
                self._period_days(self.start.replace(tzinfo=None), self.freq), 1
            ):
                if period > 10000:
                    raise ScheduleError(
                        "rule produced no occurrence in a reasonable interval"
                    )
                days = sorted(days)
                if self.bysetpos:
                    days = [
                        days[pos - 1 if pos > 0 else pos]
                        for pos in self.bysetpos
                        if -len(days) <= (pos - 1 if pos > 0 else pos) < len(days)
                    ]
                for day in days:
                    if day > after:
                        localized = _localize(day, self.zone)
                        if localized is not None:
                            yield localized

    def next_after(self, after: datetime) -> Occurrence | None:
        if after.tzinfo is None:
            after = after.replace(tzinfo=UTC)
        after_utc = after.astimezone(UTC)
        if self.freq in ("MINUTELY", "HOURLY"):
            delta = (
                timedelta(minutes=self.interval)
                if self.freq == "MINUTELY"
                else timedelta(hours=self.interval)
            )
            elapsed = (after - self.start).total_seconds()
            index = max(0, int(elapsed // delta.total_seconds()) + 1)
            for _ in range(10000):
                candidate = self.start + index * delta
                if self.count is not None and index > self.count:
                    return None
                occurrence = _localize(candidate, self.zone)
                if occurrence is None:
                    index += 1
                    continue
                if self.until and occurrence.utc > self.until:
                    return None
                return occurrence
            return None
        for index, occurrence in enumerate(
            self._occurrences(
                self.start.replace(tzinfo=None) - timedelta(microseconds=1)
            ),
            1,
        ):
            if self.count is not None and index > self.count:
                return None
            if self.until and occurrence.utc > self.until:
                return None
            if occurrence.utc > after_utc:
                return occurrence
        return None

    def latest_due(self, after: datetime | None, now: datetime) -> Occurrence | None:
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        if after is not None and after.tzinfo is None:
            after = after.replace(tzinfo=UTC)
        if self.freq in ("MINUTELY", "HOURLY"):
            delta = (
                timedelta(minutes=self.interval)
                if self.freq == "MINUTELY"
                else timedelta(hours=self.interval)
            )
            index = int((now - self.start).total_seconds() // delta.total_seconds())
            if self.count is not None:
                index = min(index, self.count - 1)
            for _ in range(10000):
                if index < 0:
                    return None
                candidate = self.start + index * delta
                occurrence = _localize(candidate, self.zone)
                if occurrence is None:
                    index -= 1
                    continue
                if after is not None and occurrence.utc <= after:
                    return None
                if self.until and occurrence.utc > self.until:
                    index -= 1
                    continue
                return occurrence
            return None
        latest = None
        for index, occurrence in enumerate(
            self._occurrences(
                self.start.replace(tzinfo=None) - timedelta(microseconds=1)
            ),
            1,
        ):
            if self.count is not None and index > self.count:
                break
            if occurrence.utc > now:
                break
            if after is not None and occurrence.utc <= after:
                continue
            latest = occurrence
        if latest is not None and self.until and latest.utc > self.until:
            return None
        return latest


def _monthday_match(day: datetime, values: tuple[int, ...]) -> bool:
    last = calendar.monthrange(day.year, day.month)[1]
    return any(
        value > 0 and day.day == value or value < 0 and day.day == last + value + 1
        for value in values
    )


def _yearday_match(day: datetime, values: tuple[int, ...]) -> bool:
    last = 366 if calendar.isleap(day.year) else 365
    ordinal = day.timetuple().tm_yday
    return any(
        value > 0 and ordinal == value or value < 0 and ordinal == last + value + 1
        for value in values
    )


def _month_days(
    year: int, month: int, rules: tuple[tuple[int, int | None], ...]
) -> list[datetime]:
    days = [
        datetime(year, month, day)
        for day in range(1, calendar.monthrange(year, month)[1] + 1)
    ]
    if not rules:
        return days
    result = []
    for weekday, ordinal in rules:
        matching = [day for day in days if day.weekday() == weekday]
        if ordinal is None:
            result.extend(matching)
        elif ordinal > 0 and len(matching) >= ordinal:
            result.append(matching[ordinal - 1])
        elif ordinal < 0 and len(matching) >= -ordinal:
            result.append(matching[ordinal])
    return result


def _year_days(year: int, rules: tuple[tuple[int, int | None], ...]) -> list[datetime]:
    days = [
        datetime(year, 1, 1) + timedelta(days=i)
        for i in range(366 if calendar.isleap(year) else 365)
    ]
    if not rules:
        return days
    result = []
    for weekday, ordinal in rules:
        matching = [day for day in days if day.weekday() == weekday]
        if ordinal is None:
            result.extend(matching)
        elif ordinal > 0 and len(matching) >= ordinal:
            result.append(matching[ordinal - 1])
        elif ordinal < 0 and len(matching) >= -ordinal:
            result.append(matching[ordinal])
    return result


@dataclass(frozen=True)
class ScheduledTask:
    id: str
    title: str
    prompt: str
    rrule: str
    target: str
    status: TaskStatus
    created_at: str
    updated_at: str
    next_scheduled_at: str | None
    next_scheduled_local: str | None
    last_delivered_at: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "prompt": self.prompt,
            "rrule": self.rrule,
            "target": self.target,
            "status": self.status.value,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
            "scheduledAt": self.next_scheduled_at,
            "scheduledAtLocal": self.next_scheduled_local,
            "lastDelivery": self.last_delivered_at,
        }


@dataclass(frozen=True)
class ScheduledOccurrence:
    task: ScheduledTask
    occurrence: Occurrence

    def to_dict(self) -> dict[str, Any]:
        return {"task": self.task.to_dict(), "occurrence": self.occurrence.to_dict()}


class Scheduler:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scheduled_tasks (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    rrule TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    next_scheduled_at TEXT,
                    next_scheduled_local TEXT,
                    last_delivered_at TEXT
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS scheduled_next ON scheduled_tasks(status, next_scheduled_at)"
            )

    @staticmethod
    def _now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _from_row(row: sqlite3.Row) -> ScheduledTask:
        return ScheduledTask(
            id=row["id"],
            title=row["title"],
            prompt=row["prompt"],
            rrule=row["rrule"],
            target=row["target"],
            status=TaskStatus(row["status"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            next_scheduled_at=row["next_scheduled_at"],
            next_scheduled_local=row["next_scheduled_local"],
            last_delivered_at=row["last_delivered_at"],
        )

    def _get(self, connection: sqlite3.Connection, task_id: str) -> ScheduledTask:
        row = connection.execute(
            "SELECT * FROM scheduled_tasks WHERE id = ?", (task_id,)
        ).fetchone()
        if row is None:
            raise ScheduleNotFoundError(task_id)
        return self._from_row(row)

    def create(
        self, title: str, prompt: str, rrule: str, *, target: str = "this_session"
    ) -> ScheduledTask:
        if not title.strip() or len(title) > 120:
            raise ScheduleError("title must have 1-120 characters")
        if not prompt.strip():
            raise ScheduleError("prompt must not be empty")
        if target not in _TARGETS:
            raise ScheduleError(f"invalid target: {target}")
        rule = RRule.parse(rrule)
        first = rule.next_after(rule.start - timedelta(microseconds=1))
        if first is None:
            raise ScheduleError("rule has no occurrence")
        now = self._now().isoformat()
        task_id = uuid.uuid4().hex
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO scheduled_tasks (
                    id, title, prompt, rrule, target, status, created_at, updated_at,
                    next_scheduled_at, next_scheduled_local
                ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    task_id,
                    title.strip(),
                    prompt,
                    rrule,
                    target,
                    now,
                    now,
                    first.utc.isoformat(),
                    first.local.isoformat(),
                ),
            )
            return self._get(connection, task_id)

    def get(self, task_id: str) -> ScheduledTask:
        with self._connection() as connection:
            return self._get(connection, task_id)

    def list(self, *, active_only: bool = False) -> list[ScheduledTask]:
        query = "SELECT * FROM scheduled_tasks"
        if active_only:
            query += " WHERE status = 'active'"
        query += " ORDER BY next_scheduled_at IS NULL, next_scheduled_at, id"
        with self._connection() as connection:
            rows = connection.execute(query).fetchall()
        return [self._from_row(row) for row in rows]

    def pause(self, task_id: str) -> ScheduledTask:
        with self._connection() as connection:
            task = self._get(connection, task_id)
            if task.status is TaskStatus.ENDED:
                raise ScheduleError("cannot pause an ended task")
            connection.execute(
                "UPDATE scheduled_tasks SET status = 'paused', updated_at = ? WHERE id = ?",
                (self._now().isoformat(), task_id),
            )
            return self._get(connection, task_id)

    def resume(self, task_id: str) -> ScheduledTask:
        with self._connection() as connection:
            task = self._get(connection, task_id)
            if task.next_scheduled_at is None:
                connection.execute(
                    "UPDATE scheduled_tasks SET status = 'ended', updated_at = ? WHERE id = ?",
                    (self._now().isoformat(), task_id),
                )
            else:
                connection.execute(
                    "UPDATE scheduled_tasks SET status = 'active', updated_at = ? WHERE id = ?",
                    (self._now().isoformat(), task_id),
                )
            return self._get(connection, task_id)

    def delete(self, task_id: str) -> None:
        with self._connection() as connection:
            result = connection.execute(
                "DELETE FROM scheduled_tasks WHERE id = ?", (task_id,)
            )
            if result.rowcount == 0:
                raise ScheduleNotFoundError(task_id)

    def poll(self, *, now: datetime | None = None) -> list[ScheduledOccurrence]:
        now = now or self._now()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        due = []
        for task in self.list(active_only=True):
            rule = RRule.parse(task.rrule)
            after = _dt(task.last_delivered_at) if task.last_delivered_at else None
            occurrence = rule.latest_due(after, now)
            if occurrence is None:
                continue
            if occurrence.utc.isoformat() != task.next_scheduled_at:
                with self._connection() as connection:
                    connection.execute(
                        "UPDATE scheduled_tasks SET next_scheduled_at = ?, next_scheduled_local = ?, updated_at = ? WHERE id = ?",
                        (
                            occurrence.utc.isoformat(),
                            occurrence.local.isoformat(),
                            self._now().isoformat(),
                            task.id,
                        ),
                    )
            due.append(ScheduledOccurrence(task, occurrence))
        return due

    def acknowledge(self, task_id: str) -> ScheduledTask:
        with self._connection() as connection:
            task = self._get(connection, task_id)
            if not task.next_scheduled_at:
                raise ScheduleError("no pending occurrence to acknowledge")
            scheduled = _dt(task.next_scheduled_at)
            if scheduled > self._now():
                raise ScheduleError("cannot acknowledge a future occurrence")
            rule = RRule.parse(task.rrule)
            following = rule.next_after(scheduled)
            next_utc = following.utc.isoformat() if following else None
            next_local = following.local.isoformat() if following else None
            status = TaskStatus.ACTIVE if following else TaskStatus.ENDED
            connection.execute(
                """
                UPDATE scheduled_tasks SET last_delivered_at = ?, next_scheduled_at = ?,
                    next_scheduled_local = ?, status = ?, updated_at = ? WHERE id = ?
                """,
                (
                    task.next_scheduled_at,
                    next_utc,
                    next_local,
                    status.value,
                    self._now().isoformat(),
                    task_id,
                ),
            )
            return self._get(connection, task_id)


ScheduleStore = Scheduler
