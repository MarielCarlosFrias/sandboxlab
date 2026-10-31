"""Unit tests for report persistence."""

import pytest

from sandboxlab.core.errors import InvalidRequestError
from sandboxlab.core.models import Report, ReportIsolation, ReportRequest
from sandboxlab.report import store


def _report(run_id="t123") -> Report:
    return Report(
        run_id=run_id,
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/bin/true", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )


@pytest.fixture(autouse=True)
def _tmpdir(monkeypatch, tmp_path):
    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path)


def test_save_and_load_roundtrip():
    store.save_report(_report())
    loaded = store.load_report("t123")
    assert loaded.run_id == "t123"
    assert loaded.request.binary == "/bin/true"


def test_path_traversal_rejected():
    with pytest.raises(InvalidRequestError):
        store.load_report("../..")
    with pytest.raises(InvalidRequestError):
        store.save_report(_report(run_id="../evil"))


def test_missing_report_raises():
    with pytest.raises(InvalidRequestError):
        store.load_report("nao-existe")


def test_list_runs():
    store.save_report(_report("aaa"))
    store.save_report(_report("bbb"))
    runs = store.list_runs()
    ids = {r["run_id"] for r in runs}
    assert {"aaa", "bbb"} <= ids
