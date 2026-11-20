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


@pytest.mark.parametrize(
    "bad_id",
    ["", ".", "..", "../evil", "a/b", "a\\b", "/absolute", "a" * 65, "id-é"],
)
def test_store_and_runlog_share_traversal_safe_validation(bad_id):
    from sandboxlab.core import runlog

    with pytest.raises(InvalidRequestError):
        store.load_report(bad_id)
    with pytest.raises(InvalidRequestError):
        store.save_report(_report(run_id=bad_id))
    with pytest.raises(InvalidRequestError):
        runlog.stdout_path(bad_id)
    with pytest.raises(InvalidRequestError):
        runlog.report_path(bad_id)


def test_api_style_alphanumeric_id_is_accepted(tmp_path, monkeypatch):
    from sandboxlab.core import runlog

    monkeypatch.setattr(runlog, "runs_dir", lambda: tmp_path)
    run_id = "abcXYZ019"
    store.save_report(_report(run_id))
    assert store.load_report(run_id).run_id == run_id
    assert runlog.report_path(run_id) == tmp_path / run_id / "report.json"
