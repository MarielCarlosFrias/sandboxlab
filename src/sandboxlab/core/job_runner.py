"""Asynchronous, durable execution service built on :class:'JobStore'.

The store is the source of truth. Workers only claim jobs through its atomic
state transitions, so running and per-profile quotas remain effective even
when several workers compete for the same queue.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any, Self

from .jobs import (
    AuditEvent,
    InvalidTransitionError,
    Job,
    JobNotFoundError,
    JobStatus,
    JobStore,
    QuotaExceededError,
)
from .models import Report, RunRequest

logger = logging.getLogger(__name__)


class JobRunner:
    """Run persisted jobs on a configurable set of cooperative workers.

    'core_run' is injectable to keep the scheduler independent from backend
    selection (and to make it testable without executing a real sandbox).
    Recovery happens before workers start: stale 'running' rows become
    'failed'/'interrupted' while persisted 'queued' rows are resumed.

    'close()' stops new submissions and further claims. It does **not** kill
    or relabel an in-flight synchronous 'core_run'. Unless 'cancel=True'
    is requested, that call can finish normally; if the process goes away,
    the next runner recovers its durable 'running' row as interrupted.
    """

    def __init__(
        self,
        store: JobStore,
        core_run: Callable[..., Report] | None = None,
        *,
        concurrency: int = 1,
        poll_interval: float = 0.05,
        autostart: bool = True,
        recover: bool = True,
    ) -> None:
        if isinstance(concurrency, bool) or not isinstance(concurrency, int):
            raise TypeError("concurrency must be a positive integer")
        if concurrency <= 0:
            raise ValueError("concurrency must be a positive integer")
        if isinstance(poll_interval, bool) or poll_interval <= 0:
            raise ValueError("poll_interval must be positive")

        self.store = store
        self.concurrency = concurrency
        self.poll_interval = float(poll_interval)
        self._core_run = core_run
        self._condition = threading.Condition()
        self._cancel_events: dict[str, threading.Event] = {}
        self._running: set[str] = set()
        self._threads: list[threading.Thread] = []
        self._started = False
        self._closed = False

        if recover:
            self.store.recover_interrupted()
        if autostart:
            self.start()

    def start(self) -> None:
        """Start workers once; queued rows can then be claimed."""
        with self._condition:
            if self._closed:
                raise RuntimeError("job runner is closed")
            if self._started:
                return
            self._started = True
            for index in range(self.concurrency):
                thread = threading.Thread(
                    target=self._worker_main,
                    name=f"sandboxlab-job-{index}",
                    daemon=True,
                )
                self._threads.append(thread)
                thread.start()
            self._condition.notify_all()

    @staticmethod
    def _request_data(
        request: RunRequest | Mapping[str, Any], profile: str | None
    ) -> tuple[dict[str, Any], str]:
        if isinstance(request, RunRequest):
            parsed = request
        elif isinstance(request, Mapping):
            parsed = RunRequest(**dict(request))
        else:
            raise TypeError("request must be a RunRequest or a mapping")

        selected = profile if profile is not None else parsed.profile
        if selected is None:
            from .settings import Settings

            selected = Settings.load().default_profile
        # Resolve the default at submission, not when a restarted process
        # eventually claims the row. The event itself is process-local and is
        # deliberately excluded from durable JSON.
        parsed = parsed.model_copy(update={"profile": selected, "cancel_event": None})
        data = parsed.model_dump(mode="json", exclude={"cancel_event"})
        return data, selected

    def submit(
        self,
        request: RunRequest | Mapping[str, Any],
        *,
        profile: str | None = None,
    ) -> Job:
        """Persist and return a 'queued' job before making it runnable."""
        data, selected_profile = self._request_data(request, profile)
        # Creation and the closed check share the scheduler lock. Therefore a
        # successful submit is always followed by a worker notification, and
        # close cannot leave a just-created row unnoticed by this service.
        with self._condition:
            if self._closed:
                raise RuntimeError("job runner is closed")
            job = self.store.create(data, profile=selected_profile)
            self._cancel_events[job.id] = threading.Event()
            self._condition.notify_all()
            return job

    def get(self, job_id: str) -> Job:
        return self.store.get(job_id)

    def events(self, job_id: str) -> list[AuditEvent]:
        """Expose the job's hash-chained audit events, oldest first."""
        self.store.get(job_id)  # an unknown id is not an empty audit trail
        return self.store.audit(job_id)

    def cancel(self, job_id: str, *, reason: str = "cancelled by caller") -> Job:
        """Persist cancellation and signal this process's cooperative event.

        The engine may still be unwinding when this method returns. A worker
        never overwrites a persisted cancellation with a later success/failure.
        Store idempotency and terminal-state errors are preserved.
        """
        previous = self.store.get(job_id)
        job = self.store.cancel(job_id, reason=reason)
        with self._condition:
            event = self._cancel_events.get(job_id)
            if event is not None:
                event.set()
            if previous.status is JobStatus.QUEUED and job_id not in self._running:
                self._cancel_events.pop(job_id, None)
            self._condition.notify_all()
        return job

    def _claim_next(self) -> tuple[Job, threading.Event] | None:
        # JobStore.list is newest-first; FIFO claims use the reverse order.
        candidates = reversed(self.store.list(status=JobStatus.QUEUED))
        for candidate in candidates:
            # Holding the scheduler lock through the atomic claim gives close
            # a clean cut-off: every already-claimed row is visible as running.
            with self._condition:
                if self._closed:
                    return None
                event = self._cancel_events.setdefault(candidate.id, threading.Event())
                try:
                    claimed = self.store.transition(candidate.id, JobStatus.RUNNING)
                except QuotaExceededError:
                    # A full global/profile quota is backpressure, not a job
                    # failure. Try another profile, then wait for capacity.
                    continue
                except (InvalidTransitionError, JobNotFoundError):
                    # Another worker or a cancellation won the race.
                    continue
                self._running.add(claimed.id)
                return claimed, event
        return None

    @staticmethod
    def _report_data(report: Report | Mapping[str, Any]) -> dict[str, Any]:
        if isinstance(report, Report):
            return report.model_dump(mode="json")
        if isinstance(report, Mapping):
            return dict(report)
        model_dump = getattr(report, "model_dump", None)
        if callable(model_dump):
            data = model_dump(mode="json")
            if isinstance(data, dict):
                return data
        raise TypeError("core_run must return a Report or a report mapping")

    def _execute(self, job: Job, event: threading.Event) -> None:
        try:
            current = self.store.get(job.id)
            if current.status is not JobStatus.RUNNING or event.is_set():
                return
            request = RunRequest(**job.request)
            request = request.model_copy(
                update={"profile": job.profile, "cancel_event": event}
            )
            try:
                if self._core_run is None:
                    from .engine import run as core_run
                else:
                    core_run = self._core_run
                report = core_run(request, run_id=job.id)
                report_data = self._report_data(report)
            except Exception as exc:  # noqa: BLE001 - a job isolates failures
                self._fail(job.id, str(exc) or type(exc).__name__)
                return

            try:
                current = self.store.get(job.id)
                if current.status is not JobStatus.RUNNING:
                    return
                if event.is_set():
                    try:
                        self.store.cancel(job.id, reason="cancelled by caller")
                    except InvalidTransitionError:
                        pass
                    return
                self.store.transition(job.id, JobStatus.SUCCEEDED, report=report_data)
            except InvalidTransitionError:
                # Cancellation or process recovery won while core_run ran.
                pass
            except Exception as exc:  # noqa: BLE001 - do not strand a live row
                self._fail(job.id, f"could not persist report: {exc}")
        except JobNotFoundError:
            pass
        except Exception as exc:  # noqa: BLE001 - leave recovery as the fallback
            self._fail(job.id, str(exc) or type(exc).__name__)
        finally:
            with self._condition:
                self._running.discard(job.id)
                self._cancel_events.pop(job.id, None)
                self._condition.notify_all()

    def _fail(self, job_id: str, reason: str) -> None:
        try:
            current = self.store.get(job_id)
            if current.status is JobStatus.RUNNING:
                self.store.transition(job_id, JobStatus.FAILED, reason=reason)
        except InvalidTransitionError:
            pass
        except Exception:
            logger.exception("Could not persist failure for job %s", job_id)

    def _worker_main(self) -> None:
        while True:
            with self._condition:
                if self._closed:
                    return
            try:
                claimed = self._claim_next()
            except Exception:
                logger.exception("Could not claim a queued job")
                claimed = None
            if claimed is not None:
                self._execute(*claimed)
                continue
            with self._condition:
                if self._closed:
                    return
                self._condition.wait(self.poll_interval)

    def close(
        self,
        *,
        cancel: bool = False,
        wait: bool = False,
        timeout: float | None = None,
    ) -> None:
        """Stop scheduling, optionally requesting cooperative cancellation.

        With the default 'wait=False', this method never waits for a blocking
        engine call and never pretends that such a call stopped. 'wait=True'
        (or a timeout) only waits for worker threads; it does not change job
        states. Rows left 'running' are eligible for restart recovery.
        """
        if timeout is not None and timeout < 0:
            raise ValueError("timeout must be non-negative or None")
        with self._condition:
            self._closed = True
            self._condition.notify_all()
        if cancel:
            for status in (JobStatus.QUEUED, JobStatus.RUNNING):
                for job in self.store.list(status=status):
                    try:
                        self.cancel(job.id, reason="job runner closed")
                    except InvalidTransitionError:
                        pass
        if wait or timeout is not None:
            deadline = None if timeout is None else time.monotonic() + timeout
            with self._condition:
                threads = list(self._threads)
            for thread in threads:
                remaining = (
                    None if deadline is None else max(0.0, deadline - time.monotonic())
                )
                thread.join(remaining)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
