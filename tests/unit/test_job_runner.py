"""Scheduler integration tests using only fake in-process core runs."""

from __future__ import annotations

import threading
import time
from collections import Counter
from datetime import UTC, datetime

import pytest

from sandboxlab.core.job_runner import JobRunner
from sandboxlab.core.jobs import JobStatus, JobStore, QuotaExceededError
from sandboxlab.core.models import Report, ReportIsolation, ReportRequest


def _report(request, run_id, stdout="ok"):
    report = Report(
        run_id=run_id,
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(
            binary=str(request.binary),
            args=request.args,
            profile=request.profile or "strict",
        ),
        isolation=ReportIsolation(level=1, backend="fake"),
    )
    report.output.stdout = stdout
    return report


def _immediate(request, run_id=None, **kwargs):
    return _report(request, run_id or "immediate")


def _wait_status(store, job_id, status, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = store.get(job_id)
        if job.status is status:
            return job
        time.sleep(0.01)
    pytest.fail(f"job {job_id} did not reach {status}: {store.get(job_id)}")


def _request(profile="strict"):
    return {"binary": "/fake/program", "args": ["arg"], "profile": profile}


def test_submit_is_persistent_before_start_and_immediate_report_is_json(tmp_path):
    path = tmp_path / "jobs.db"
    store = JobStore(path)
    paused = JobRunner(store, _immediate, autostart=False, recover=False)
    submitted = paused.submit(_request())

    assert submitted.status is JobStatus.QUEUED
    assert JobStore(path).get(submitted.id).status is JobStatus.QUEUED
    assert "cancel_event" not in submitted.request
    paused.close()

    runner = JobRunner(store, _immediate, poll_interval=0.01)
    try:
        finished = _wait_status(store, submitted.id, JobStatus.SUCCEEDED)
        assert finished.report["run_id"] == submitted.id
        assert finished.report["output"] == {
            "untrusted": True,
            "stdout": "ok",
            "stderr": "",
            "truncated": False,
        }
        assert finished.started_at is not None
        assert finished.finished_at is not None
        assert [event.action for event in runner.events(submitted.id)] == [
            "created",
            "transition",
            "transition",
        ]
        assert store.verify_audit() is True

        reopened = JobStore(path).get(submitted.id)
        assert reopened.status is JobStatus.SUCCEEDED
        assert reopened.report == finished.report
    finally:
        runner.close(wait=True, timeout=1)


def test_core_exception_becomes_failed_without_stopping_next_job(tmp_path):
    def sometimes_fails(request, run_id=None, **kwargs):
        if "boom" in request.args:
            raise RuntimeError("fake explosion")
        return _report(request, run_id)

    runner = JobRunner(JobStore(tmp_path / "jobs.db"), sometimes_fails)
    try:
        failed = runner.submit({"binary": "/fake", "args": ["boom"]})
        succeeded = runner.submit({"binary": "/fake", "args": ["fine"]})
        failed = _wait_status(runner.store, failed.id, JobStatus.FAILED)
        assert "fake explosion" in failed.reason
        assert failed.report is None
        _wait_status(runner.store, succeeded.id, JobStatus.SUCCEEDED)
    finally:
        runner.close(wait=True, timeout=1)


def test_cancel_running_and_queued_jobs_uses_individual_events(tmp_path):
    started = threading.Event()
    observed_cancel = threading.Event()

    def cancellable(request, run_id=None, **kwargs):
        started.set()
        assert request.cancel_event is not None
        assert request.cancel_event.wait(2), "job event was not signaled"
        observed_cancel.set()
        return _report(request, run_id)

    runner = JobRunner(JobStore(tmp_path / "jobs.db"), cancellable, concurrency=1)
    try:
        running = runner.submit(_request())
        queued = runner.submit(_request())
        assert started.wait(1)
        _wait_status(runner.store, running.id, JobStatus.RUNNING)

        cancelled_queued = runner.cancel(queued.id, reason="not needed")
        assert cancelled_queued.status is JobStatus.CANCELLED
        cancelled_running = runner.cancel(running.id, reason="stop now")
        assert cancelled_running.status is JobStatus.CANCELLED
        assert observed_cancel.wait(1)
        runner.close(wait=True, timeout=1)

        assert runner.get(running.id).status is JobStatus.CANCELLED
        assert runner.get(running.id).reason == "stop now"
        assert runner.get(queued.id).reason == "not needed"
        assert runner.get(running.id).report is None
        assert [
            event.details.get("to")
            for event in runner.events(running.id)
            if event.action == "transition"
        ] == ["running"]
        assert runner.cancel(running.id).reason == "stop now"
    finally:
        runner.close()


def test_concurrency_and_store_quotas_are_backpressure(tmp_path):
    store = JobStore(
        tmp_path / "jobs.db", max_running=2, max_per_profile=1, max_queued=2
    )
    started = threading.Condition()
    release = threading.Event()
    active = 0
    peak = 0
    per_profile = Counter()
    profile_peaks = Counter()
    started_count = 0

    def slow(request, run_id=None, **kwargs):
        nonlocal active, peak, started_count
        with started:
            active += 1
            started_count += 1
            peak = max(peak, active)
            per_profile[request.profile] += 1
            profile_peaks[request.profile] = max(
                profile_peaks[request.profile], per_profile[request.profile]
            )
            started.notify_all()
        assert release.wait(3)
        with started:
            active -= 1
            per_profile[request.profile] -= 1
        return _report(request, run_id)

    runner = JobRunner(store, slow, concurrency=3, poll_interval=0.01)
    try:
        strict_running = runner.submit(_request("strict"))
        _wait_status(store, strict_running.id, JobStatus.RUNNING)
        strict_queued = runner.submit(_request("strict"))
        lenient_running = runner.submit(_request("lenient"))
        with started:
            assert started.wait_for(lambda: started_count == 2, timeout=1)
        assert store.get(strict_queued.id).status is JobStatus.QUEUED

        lenient_queued = runner.submit(_request("lenient"))
        with pytest.raises(QuotaExceededError):
            runner.submit(_request("other"))
        assert store.get(strict_queued.id).status is JobStatus.QUEUED
        assert store.get(lenient_queued.id).status is JobStatus.QUEUED

        release.set()
        for job in (
            strict_running,
            strict_queued,
            lenient_running,
            lenient_queued,
        ):
            _wait_status(store, job.id, JobStatus.SUCCEEDED)
        assert peak == 2
        assert profile_peaks == {"strict": 1, "lenient": 1}
    finally:
        release.set()
        runner.close(wait=True, timeout=1)


def test_close_leaves_running_for_recovery_and_restart_resumes_queued(tmp_path):
    path = tmp_path / "jobs.db"
    store = JobStore(path)
    started = threading.Event()
    release_old = threading.Event()
    old_returned = threading.Event()

    def old_slow_run(request, run_id=None, **kwargs):
        started.set()
        assert release_old.wait(3)
        old_returned.set()
        return _report(request, run_id, stdout="old")

    old_runner = JobRunner(store, old_slow_run, poll_interval=0.01)
    old_job = old_runner.submit(_request())
    assert started.wait(1)
    queued = old_runner.submit(_request())
    _wait_status(store, old_job.id, JobStatus.RUNNING)

    # No cancellation and no join: a blocking core_run remains honestly running.
    old_runner.close()
    assert store.get(old_job.id).status is JobStatus.RUNNING
    assert store.get(queued.id).status is JobStatus.QUEUED

    new_runner = JobRunner(JobStore(path), _immediate, poll_interval=0.01)
    try:
        interrupted = store.get(old_job.id)
        assert interrupted.status is JobStatus.FAILED
        assert "interrupted" in interrupted.reason
        assert any(
            event.action == "recovered" for event in new_runner.events(old_job.id)
        )
        _wait_status(store, queued.id, JobStatus.SUCCEEDED)

        # The old call returning after recovery cannot overwrite the new state.
        release_old.set()
        assert old_returned.wait(1)
        old_runner.close(wait=True, timeout=1)
        assert store.get(old_job.id).status is JobStatus.FAILED
        assert store.get(old_job.id).report is None
    finally:
        release_old.set()
        old_runner.close(wait=True, timeout=1)
        new_runner.close(wait=True, timeout=1)


def test_close_rejects_new_submissions(tmp_path):
    runner = JobRunner(JobStore(tmp_path / "jobs.db"), _immediate, autostart=False)
    runner.close()
    with pytest.raises(RuntimeError, match="closed"):
        runner.submit(_request())
