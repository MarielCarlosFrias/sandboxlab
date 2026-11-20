"""Live output of a run (spec §10, D40).

The backend writes stdout/stderr **as they happen** into
``<data_dir>/runs/<run_id>/stdout.log`` and ``stderr.log``. That gives
three things at once:

* the GUI can show the output while the program runs (no more waiting
  blind for a 90 s game);
* the REST API can stream it over the WebSocket (the old behaviour was a
  replay after the run);
* an MCP agent can read the log of a run it started in the background.

The files live next to the report, so a run is a self-contained folder.
"""

from __future__ import annotations

import re
from pathlib import Path

from .config import runs_dir
from .errors import InvalidRequestError

STDOUT_NAME = "stdout.log"
STDERR_NAME = "stderr.log"
REPORT_NAME = "report.json"

_RUN_ID_RE = re.compile(r"[A-Za-z0-9]{1,64}\Z")


def validate_run_id(run_id: str) -> str:
    """Return a safe run id or reject it before composing any path.

    This is the single validation rule shared by live logs and the report
    store. It intentionally matches the API's alphanumeric id contract.
    """
    if not isinstance(run_id, str) or _RUN_ID_RE.fullmatch(run_id) is None:
        raise InvalidRequestError(f"run_id inválido: '{run_id}'")
    return run_id


def run_dir(run_id: str) -> Path:
    """The folder of a run.

    COMPOSES the path only: creating it eagerly made read-only/limited
    environments crash on mere reads (e.g. the GUI following a log while
    the data dir is not writable). Writers create the folder themselves.
    """
    return runs_dir() / validate_run_id(run_id)


def ensure_run_dir(run_id: str) -> Path:
    """Create and return the run folder (callers that WRITE use this)."""
    path = run_dir(run_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def stdout_path(run_id: str) -> Path:
    return run_dir(run_id) / STDOUT_NAME


def stderr_path(run_id: str) -> Path:
    return run_dir(run_id) / STDERR_NAME


def report_path(run_id: str) -> Path:
    return run_dir(run_id) / REPORT_NAME


def tail(path: Path, offset: int = 0, limit: int = 200_000) -> tuple[str, int]:
    """Read what is new in a log file.

    Returns (text, new_offset). The text is capped (the caller asks for
    the tail, not the whole history).
    """
    try:
        size = path.stat().st_size
    except OSError:
        return "", offset
    if size <= offset:
        return "", offset
    try:
        with path.open("rb") as fh:
            fh.seek(offset)
            data = fh.read(limit)
            new_offset = fh.tell()
    except OSError:
        return "", offset
    if len(data) > limit:
        data = data[-limit:]
    return data.decode("utf-8", errors="replace"), new_offset
