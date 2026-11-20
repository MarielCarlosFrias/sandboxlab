"""Unit tests for MCP tool security rules (spec §13). No SDK required."""

import json
from datetime import UTC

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
