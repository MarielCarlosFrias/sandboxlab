"""RRULE, persistence, DST and explicit delivery tests."""

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from sandboxlab.core.scheduler import RRule, ScheduleError, Scheduler, TaskStatus


def test_one_shot_poll_ack_and_end(tmp_path):
    store = Scheduler(tmp_path / "schedule.db")
    task = store.create(
        "one shot",
        "do work",
        "DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1",
    )
    due = store.poll(now=datetime(2026, 1, 2, tzinfo=UTC))
    assert len(due) == 1
    assert due[0].occurrence.utc == datetime(2026, 1, 1, 9, tzinfo=UTC)
    store.acknowledge(task.id)
    assert store.get(task.id).status is TaskStatus.ENDED
    assert store.poll(now=datetime(2026, 1, 3, tzinfo=UTC)) == []


def test_minutely_count_is_enforced(tmp_path):
    rule = RRule.parse("DTSTART:20260101T000000Z\nRRULE:FREQ=MINUTELY;COUNT=2")
    first = rule.next_after(datetime(2026, 1, 1, tzinfo=UTC))
    second = rule.next_after(first.utc)
    assert first.utc == datetime(2026, 1, 1, 0, 1, tzinfo=UTC)
    assert second.utc == datetime(2026, 1, 1, 0, 2, tzinfo=UTC)
    assert rule.next_after(second.utc) is None


def test_daily_interval_and_monthday(tmp_path):
    rule = RRule.parse("DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;INTERVAL=2;BYHOUR=9")
    assert rule.next_after(datetime(2026, 1, 3, 9, tzinfo=UTC)).utc == datetime(
        2026, 1, 5, 9, tzinfo=UTC
    )
    monthly = RRule.parse("DTSTART:20260115T090000Z\nRRULE:FREQ=MONTHLY;BYMONTHDAY=-1")
    assert monthly.next_after(datetime(2026, 1, 15, tzinfo=UTC)).utc == datetime(
        2026, 1, 31, 9, tzinfo=UTC
    )


def test_monthly_last_friday_and_bysetpos():
    rule = RRule.parse(
        "DTSTART:20260101T090000Z\nRRULE:FREQ=MONTHLY;BYDAY=-1FR;BYSETPOS=-1"
    )
    assert rule.next_after(datetime(2026, 1, 31, tzinfo=UTC)).utc == datetime(
        2026, 2, 27, 9, tzinfo=UTC
    )
    weekdays = RRule.parse(
        "DTSTART:20260101T090000Z\nRRULE:FREQ=MONTHLY;BYDAY=MO,TU;BYSETPOS=1,2"
    )
    assert weekdays.next_after(datetime(2026, 1, 1, tzinfo=UTC)).utc == datetime(
        2026, 1, 5, 9, tzinfo=UTC
    )


def test_yearly_weekno_and_yearday():
    rule = RRule.parse(
        "DTSTART:20260101T090000Z\nRRULE:FREQ=YEARLY;BYWEEKNO=1;BYDAY=MO"
    )
    assert rule.next_after(datetime(2026, 1, 1, tzinfo=UTC)).utc == datetime(
        2027, 1, 4, 9, tzinfo=UTC
    )
    last_week = RRule.parse(
        "DTSTART:20260101T090000Z\nRRULE:FREQ=YEARLY;BYWEEKNO=-1;BYDAY=MO"
    )
    assert last_week.next_after(datetime(2026, 12, 1, tzinfo=UTC)).utc == datetime(
        2026, 12, 28, 9, tzinfo=UTC
    )
    yearday = RRule.parse("DTSTART:20260101T090000Z\nRRULE:FREQ=YEARLY;BYYEARDAY=100")
    assert yearday.next_after(datetime(2026, 1, 1, tzinfo=UTC)).utc == datetime(
        2026, 4, 10, 9, tzinfo=UTC
    )


def test_nonexistent_dst_time_is_skipped():
    rule = RRule.parse(
        "DTSTART;TZID=America/New_York:20260307T023000\nRRULE:FREQ=DAILY;BYHOUR=2"
    )
    occurrence = rule.next_after(datetime(2026, 3, 8, tzinfo=UTC))
    assert occurrence.local.year == 2026
    assert occurrence.local.month == 3
    assert occurrence.local.day == 9
    assert occurrence.local.hour == 2
    assert occurrence.local.minute == 30


def test_repeated_time_has_no_duplicate_instant():
    rule = RRule.parse(
        "DTSTART;TZID=America/New_York:20261031T013000\nRRULE:FREQ=DAILY;BYHOUR=1"
    )
    following = rule.next_after(
        datetime(2026, 11, 1, 1, 30, tzinfo=ZoneInfo("America/New_York"))
    )
    assert following.local.day == 2


def test_pause_resume_and_latest_missed_only(tmp_path):
    store = Scheduler(tmp_path / "schedule.db")
    task = store.create(
        "daily",
        "work",
        "DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;BYHOUR=9",
    )
    store.pause(task.id)
    assert store.poll(now=datetime(2026, 1, 4, 10, tzinfo=UTC)) == []
    store.resume(task.id)
    due = store.poll(now=datetime(2026, 1, 4, 10, tzinfo=UTC))
    assert len(due) == 1
    assert due[0].occurrence.utc == datetime(2026, 1, 4, 9, tzinfo=UTC)
    store.acknowledge(task.id)
    assert store.poll(now=datetime(2026, 1, 4, 10, tzinfo=UTC)) == []


def test_invalid_rules_are_rejected(tmp_path):
    with pytest.raises(ScheduleError):
        RRule.parse("DTSTART:20260101T000000Z\nRRULE:FREQ=MINUTELY;BYHOUR=2")
    with pytest.raises(ScheduleError):
        RRule.parse("DTSTART:20260101T000000Z\nRRULE:FREQ=WEEKLY;BYDAY=1MO")
    with pytest.raises(ScheduleError):
        RRule.parse("DTSTART:20260101T000000Z\nRRULE:FREQ=YEARLY;BYWEEKNO=1;BYDAY=1MO")
    with pytest.raises(ScheduleError):
        RRule.parse("DTSTART:20260101T000000Z\nRRULE:FREQ=SECONDLY")


def test_impossible_rule_does_not_hang(tmp_path):
    with pytest.raises(ScheduleError):
        RRule.parse(
            "DTSTART:20260130T000000Z\nRRULE:FREQ=MONTHLY;BYMONTHDAY=31;BYSETPOS=2"
        ).next_after(datetime(2026, 2, 1, tzinfo=UTC))
