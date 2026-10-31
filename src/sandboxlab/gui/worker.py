"""Run worker: executes core.run() in a worker thread so the UI never
blocks (spec §15). Results travel back via Qt signals (queued, thread-safe).
"""

from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from ..core.errors import SandboxLabError
from ..core.models import RunRequest


class RunWorker(QObject):
    """Runs one sandbox execution off the UI thread."""

    finished_report = Signal(object)      # Report
    failed = Signal(str, int)             # message, sandboxlab exit code
    started_run = Signal()

    def __init__(
        self, request: RunRequest, run_id: str | None = None, parent=None
    ) -> None:
        super().__init__(parent)
        self._request = request
        self._run_id = run_id

    def run(self) -> None:
        """Blocking call — must run inside a worker thread."""
        self.started_run.emit()
        try:
            from ..core.engine import run as core_run

            report = core_run(self._request, run_id=self._run_id)
        except SandboxLabError as exc:
            self.failed.emit(exc.message, exc.exit_code)
            return
        except Exception as exc:  # defensive: GUI must not die with the core
            self.failed.emit(f"Erro interno: {exc}", 4)
            return
        self.finished_report.emit(report)
