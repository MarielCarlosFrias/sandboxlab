"""Persistence of run reports in <data_dir>/runs/<run_id>/report.json."""

from __future__ import annotations

import json

from ..core.config import runs_dir
from ..core.errors import InvalidRequestError
from ..core.models import Report
from ..core.runlog import validate_run_id


def save_report(report: Report) -> None:
    run_id = validate_run_id(report.run_id)
    run_dir = runs_dir() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "report.json").write_text(
        report.model_dump_json(indent=2), encoding="utf-8"
    )
    _prune_runs()


def _prune_runs() -> None:
    """Keep only the N most recent runs (the 'keep_runs' setting)."""
    import shutil

    from ..core.settings import Settings, SettingsError

    try:
        keep = Settings.load().keep_runs
    except SettingsError:
        # A broken configuration must not silently widen retention to the
        # defaults. Keep this report and leave pruning for a valid config.
        return
    base = runs_dir()
    try:
        entries = sorted(
            (p for p in base.iterdir() if p.is_dir()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        return
    for old in entries[keep:]:
        shutil.rmtree(old, ignore_errors=True)


def load_report(run_id: str) -> Report:
    run_id = validate_run_id(run_id)
    path = runs_dir() / run_id / "report.json"
    if not path.is_file():
        raise InvalidRequestError(f"Não existe relatório para a execução '{run_id}'.")
    try:
        return Report(**json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise InvalidRequestError(f"Relatório '{run_id}' corrompido: {exc}") from exc


def list_runs(limit: int = 20) -> list[dict]:
    out: list[dict] = []
    base = runs_dir()
    entries = sorted(
        (p for p in base.iterdir() if p.is_dir()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for run_dir in entries[:limit]:
        report_file = run_dir / "report.json"
        if not report_file.is_file():
            continue
        try:
            data = json.loads(report_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append(
            {
                "run_id": data.get("run_id", run_dir.name),
                "started_at": data.get("started_at", ""),
                "binary": data.get("request", {}).get("binary", ""),
                "profile": data.get("request", {}).get("profile", ""),
                "exit_code": data.get("result", {}).get("exit_code"),
                "risk": data.get("risk", {}).get("level", "?"),
            }
        )
    return out
