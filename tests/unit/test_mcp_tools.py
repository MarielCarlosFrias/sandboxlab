"""Unit tests for MCP tool security rules (spec §13). No SDK required."""

import json
from datetime import UTC
from pathlib import Path

import pytest

from sandboxlab.core import models
from sandboxlab.mcp_server import tools


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    """Isolated config + run store pointing at tmp_path.

    Pre-writes mcp.json allowing tmp_path (simulating a configured server);
    tests that need other settings overwrite it.
    """
    from sandboxlab.core import config
    from sandboxlab.report import store

    cfg_path = tmp_path / "mcp.json"
    cfg_path.write_text(json.dumps({"allowed_dirs": [str(tmp_path)]}))
    monkeypatch.setattr(tools, "mcp_config_path", lambda: cfg_path)
    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    monkeypatch.setattr(config, "mcp_config_path", lambda: cfg_path)
    return tmp_path


def _fake_backend_ok():
    class Fake:
        name = "fake"
        isolation_level = 1

        def execute(self, req, caps, profile, report):
            report.result.exit_code = 0
            report.output.stdout = "resultado"
            return report

    return Fake()


@pytest.fixture
def fake_engine(monkeypatch):
    """Engine with fake probe + backend so tool_sandbox_run completes."""
    from sandboxlab.core import engine

    caps = models.Capabilities(
        platform="linux",
        bwrap=True,
        bwrap_works=True,
        cgroups_v2=True,
        seccomp=True,
        ram_total_mb=8000,
        ram_available_mb=4000,
        cpu_count=4,
    )
    monkeypatch.setattr(engine.probe, "get_capabilities", lambda refresh=False: caps)
    monkeypatch.setattr(
        engine,
        "select_backend",
        lambda caps, profile, allow_weak=False: _fake_backend_ok(),
    )
    monkeypatch.setattr(engine.config, "is_root", lambda: False)


# --- rule 4: allowed directories ------------------------------------------


def test_binary_outside_allowed_dirs_refused(cfg, fake_engine):
    result = tools.tool_sandbox_run("/etc/passwd")
    assert result["exit_code"] == 2
    assert "diretórios autorizados" in result["error"]


def test_binary_inside_allowed_dir_ok(cfg, fake_engine):
    prog = cfg / "prog.py"
    prog.write_text("print('ola')")
    result = tools.tool_sandbox_run(str(prog))
    assert result["result"]["exit_code"] == 0
    assert result["output"]["untrusted"] is True
    assert "untrusted_note" in result


def test_relative_path_resolves_within_cwd(cfg, fake_engine, monkeypatch):
    monkeypatch.chdir(cfg)
    (cfg / "relative_prog.py").write_text("print('x')")
    result = tools.tool_sandbox_run("relative_prog.py")
    assert result["result"]["exit_code"] == 0


# --- rule 1: network profiles need authorization ---------------------------


def test_lenient_profile_refused_by_default(cfg, fake_engine):
    prog = cfg / "prog.py"
    prog.write_text("print('x')")
    result = tools.tool_sandbox_run(str(prog), profile="lenient")
    assert result["exit_code"] == 2
    assert "allow_network_profiles" in result["error"]


def test_lenient_profile_allowed_with_config(cfg, fake_engine):
    (tools.mcp_config_path()).write_text(
        json.dumps(
            {
                "allowed_dirs": [str(cfg)],
                "allow_network_profiles": True,
            }
        )
    )
    prog = cfg / "prog.py"
    prog.write_text("print('x')")
    result = tools.tool_sandbox_run(str(prog), profile="lenient")
    assert result["result"]["exit_code"] == 0
    assert result["request"]["profile"] == "lenient"


# --- rule 3: server caps on limits -----------------------------------------


def test_timeout_capped_by_server(cfg, fake_engine, monkeypatch):
    captured = {}

    def fake_run(req, **kwargs):
        captured["req"] = req
        captured["kwargs"] = kwargs
        return _report_from(req)

    from sandboxlab.core import engine

    monkeypatch.setattr(engine, "run", fake_run)
    prog = cfg / "prog.py"
    prog.write_text("print('x')")
    result = tools.tool_sandbox_run(str(prog), timeout_s=9999, memory_mb=99999)
    assert captured["req"].timeout_s == 300  # default server cap
    assert captured["req"].memory_mb == 2048
    assert any("timeout_s" in n for n in result["mcp_notes"])


def test_monitor_and_detail_reach_request(cfg, fake_engine, monkeypatch):
    captured = {}

    def fake_run(req, **kwargs):
        captured["req"] = req
        return _report_from(req)

    from sandboxlab.core import engine

    monkeypatch.setattr(engine, "run", fake_run)
    prog = cfg / "prog.py"
    prog.write_text("print('x')")
    tools.tool_sandbox_run(str(prog), monitor_syscalls=True, detail="full")
    assert captured["req"].monitor_syscalls is True
    assert captured["req"].detail == "full"
    refused = tools.tool_sandbox_run(str(prog), detail="tudo")
    assert refused["exit_code"] == 2


def _report_from(req):
    from datetime import datetime

    from sandboxlab.core.models import Report, ReportIsolation, ReportRequest

    return Report(
        run_id="abc123",
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(
            binary=str(req.binary), args=req.args, profile=req.profile or "strict"
        ),
        isolation=ReportIsolation(level=1, backend="fake"),
    )


# --- rules 2 + helpers: runs/report/diff/probe ------------------------------


def _saved_report(cfg):
    from datetime import datetime

    from sandboxlab.core.models import Report, ReportIsolation, ReportRequest
    from sandboxlab.report import store

    rep = Report(
        run_id="run42",
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(binary="/x/prog", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    store.save_report(rep)
    return rep


def test_get_report_marks_untrusted(cfg):
    _saved_report(cfg)
    data = tools.tool_get_report("run42")
    assert data["output"]["untrusted"] is True
    assert "untrusted_note" in data


def test_get_report_missing(cfg):
    data = tools.tool_get_report("nao-existe")
    assert data["exit_code"] == 2


def test_diff_fs(cfg):
    _saved_report(cfg)
    data = tools.tool_diff_fs("run42")
    assert data == {"created": [], "modified": [], "deleted": [], "truncated": False}


def test_list_runs_caps_limit(cfg):
    _saved_report(cfg)
    assert tools.tool_list_runs(999999)  # does not explode

    assert len(tools.tool_list_runs(1)) <= 1


def test_probe(cfg, monkeypatch):
    import sandboxlab.probe as probe_mod

    monkeypatch.setattr(
        probe_mod,
        "get_capabilities",
        lambda refresh=False: models.Capabilities(
            platform="linux",
            bwrap=True,
            bwrap_works=True,
            cgroups_v2=True,
            seccomp=True,
        ),
    )
    data = tools.tool_probe()
    assert data["isolation_level"] == 1


# --- config: fail closed -----------------------------------------------------


def test_corrupt_config_falls_back_to_defaults(cfg):
    tools.mcp_config_path().write_text("### não é json")
    result = tools.tool_sandbox_run("/etc/passwd")
    assert result["exit_code"] == 2  # still restricted
    c = tools.load_mcp_config()
    assert c["allow_network_profiles"] is False
    assert c["max_timeout_s"] == tools.DEFAULT_MAX_TIMEOUT_S


def test_unknown_profile_reported(cfg):
    result = tools.tool_sandbox_run("/x", profile="nao-existe")
    assert result["exit_code"] == 2
    assert "não existe" in result["error"]


# --- settings / logs / cancel surfaces ------------------------------------


@pytest.fixture
def isolated_settings(cfg, monkeypatch):
    from sandboxlab.core.settings import Settings

    path = cfg / "settings.json"
    monkeypatch.setattr(Settings, "path", classmethod(lambda cls: path))
    return path


def test_settings_get_returns_defaults_and_caps(isolated_settings):
    result = tools.tool_sandbox_settings()
    assert "settings" in result
    assert "server_caps" in result
    assert not isolated_settings.exists()
    assert result["settings"]["keep_runs"] >= 1
    assert result["note"] == tools.UNTRUSTED_NOTE


def test_settings_set_persists_and_applies_caps(isolated_settings):
    result = tools.tool_sandbox_settings(
        action="set", values={"keep_runs": 7, "max_timeout_s": 1800}
    )
    assert "error" not in result, result
    persisted = json.loads(isolated_settings.read_text())
    assert persisted["keep_runs"] == 7
    caps = result["server_caps"]
    assert persisted["max_timeout_s"] == min(1800, caps["max_timeout_s"])


def test_settings_reset_restores_defaults(isolated_settings):
    tools.tool_sandbox_settings(action="set", values={"keep_runs": 3})
    result = tools.tool_sandbox_settings(action="reset")
    assert "error" not in result, result
    persisted = json.loads(isolated_settings.read_text())
    assert persisted["keep_runs"] != 3 or result["settings"]["keep_runs"] != 3


def test_settings_unknown_action_is_rejected(isolated_settings):
    result = tools.tool_sandbox_settings(action="delete")
    assert result["exit_code"] == 2
    assert "action" in result["error"]


def test_settings_invalid_value_is_reported(isolated_settings):
    result = tools.tool_sandbox_settings(action="set", values={"nao_existe": 1})
    assert result["exit_code"] == 2
    assert "nao_existe" in result["error"]


def test_settings_write_failure_is_reported(isolated_settings, monkeypatch):
    from sandboxlab.core.settings import Settings

    def explode(self):
        raise OSError("disco cheio")

    monkeypatch.setattr(Settings, "save", explode)
    result = tools.tool_sandbox_settings(action="set", values={"keep_runs": 5})
    assert result["exit_code"] == 4
    assert "disco cheio" in result["error"]


@pytest.fixture
def fake_runlog(monkeypatch):
    from sandboxlab.core import runlog

    monkeypatch.setattr(runlog, "stdout_path", lambda run_id: cfg_path(run_id, "out"))
    monkeypatch.setattr(runlog, "stderr_path", lambda run_id: cfg_path(run_id, "err"))
    monkeypatch.setattr(
        runlog,
        "tail",
        lambda path, offset, limit=0: (
            (f"saída-{Path(path).name}", False)
            if str(path).endswith("-out")
            else (f"erro-{Path(path).name}", False)
        ),
    )


def cfg_path(run_id: str, kind: str):
    return Path(f"/tmp/{run_id}-{kind}")


def test_logs_returns_output_without_background_error(cfg, fake_runlog):
    tools._BACKGROUND_ERRORS.clear()
    result = tools.tool_sandbox_logs("run-ok")
    assert result["run_id"] == "run-ok"
    assert result["untrusted"] is True
    assert result["stdout"].startswith("saída-")
    assert result["stderr"].startswith("erro-")
    assert "done" not in result


def test_logs_surfaces_background_failure(cfg, fake_runlog):
    tools._BACKGROUND_ERRORS.clear()
    tools._BACKGROUND_ERRORS["run-falhado"] = {
        "error": "falhou antes de arrancar",
        "exit_code": 4,
    }
    try:
        result = tools.tool_sandbox_logs("run-falhado")
    finally:
        tools._BACKGROUND_ERRORS.clear()
    assert result["done"] is True
    assert result["error"] == "falhou antes de arrancar"
    assert result["exit_code"] == 4


def test_cancel_without_running_job_reports_404(cfg):
    result = tools.tool_sandbox_cancel("run-inexistente")
    assert result["exit_code"] == 404
    assert "run-inexistente" in result["error"]


def test_cancel_running_job(cfg, monkeypatch):
    from sandboxlab.core import cancel as cancel_registry

    monkeypatch.setattr(cancel_registry, "cancel", lambda run_id: True)
    assert tools.tool_sandbox_cancel("run-ativo") == {
        "run_id": "run-ativo",
        "cancelled": True,
    }


def test_background_error_is_exposed_then_cleared(cfg):
    from types import SimpleNamespace

    request = SimpleNamespace(binary="/bin/true", args=[], profile="strict")
    tools._BACKGROUND_ERRORS.clear()
    tools._record_background_error(
        "run-bg",
        request,
        "strict",
        "2026-01-01T00:00:00Z",
        RuntimeError("rebentou"),
    )
    try:
        report = tools.tool_get_report("run-bg")
        assert report["exit_code"] == 4
        assert report["done"] is True
        assert "rebentou" in report["error"]
        assert report["untrusted_note"] == tools.UNTRUSTED_NOTE
        assert tools._background_error("run-bg") is not None
        assert tools.tool_get_report("run-bg")["done"] is True
    finally:
        tools._BACKGROUND_ERRORS.clear()


def test_diff_fs_missing_run_reports_error(cfg):
    result = tools.tool_diff_fs("run-inexistente")
    assert result["exit_code"] != 0
    assert "error" in result
