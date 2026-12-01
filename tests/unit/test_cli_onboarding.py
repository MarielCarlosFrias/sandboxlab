"""Onboarding, agents and explicitly configured local LLM CLI tests."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from typer.testing import CliRunner

from sandboxlab.cli.main import app
from sandboxlab.core.models import Capabilities


def test_doctor_reports_real_vm_and_next_commands(monkeypatch, tmp_path):
    from sandboxlab.backends import qemu_vm
    from sandboxlab.cli import onboarding
    from sandboxlab.vm import signing

    monkeypatch.setattr(
        onboarding,
        "get_capabilities",
        lambda refresh: Capabilities(
            platform="linux",
            vm_installed=True,
            vm_accel="kvm",
            kvm=True,
            podman=False,
            wsl2=False,
            whpx=False,
        ),
    )
    monkeypatch.setattr(qemu_vm, "image_dir", lambda caps: tmp_path / "image")
    monkeypatch.setattr(signing, "minisign_executable", lambda: "/fake/minisign")
    result = CliRunner().invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["vm_ready"] is True
    assert data["vm_acceleration"] == "kvm"
    assert any("--warm-pool" in command for command in data["next_commands"])


def test_guide_points_to_usage_and_llm_configuration():
    result = CliRunner().invoke(app, ["guide", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["guide"] == "docs/USAGE.md"
    assert "SANDBOXLAB_LLM_ENDPOINT" in data["llm"]


def test_agents_run_without_llm_is_explicitly_not_remote(tmp_path, monkeypatch):
    from sandboxlab.cli import agents

    monkeypatch.setattr(agents, "data_dir", lambda: tmp_path)
    result = CliRunner().invoke(
        app,
        ["agents", "run", "worker", "--message", "hello", "--json"],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["agent"]["name"] == "worker"
    assert data["agent"]["result"] is None


def test_agents_registry_persists_across_cli_processes(tmp_path, monkeypatch):
    from sandboxlab.cli import agents

    monkeypatch.setattr(agents, "data_dir", lambda: tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["agents", "create", "worker", "--json"]).exit_code == 0
    assert (
        runner.invoke(
            app, ["agents", "send", "worker", "--message", "persisted", "--json"]
        ).exit_code
        == 0
    )
    messages = runner.invoke(app, ["agents", "messages", "worker", "--json"])
    assert messages.exit_code == 0
    assert json.loads(messages.output)[0]["content"] == "persisted"
    listed = runner.invoke(app, ["agents", "list", "--json"])
    assert any(row["name"] == "worker" for row in json.loads(listed.output))
    assert runner.invoke(app, ["agents", "cancel", "worker", "--json"]).exit_code == 0
    final = runner.invoke(app, ["agents", "list", "--json"])
    worker = next(row for row in json.loads(final.output) if row["name"] == "worker")
    assert worker["cancel_requested"] is True


def test_agents_llm_uses_explicit_local_http_server(tmp_path, monkeypatch):
    from sandboxlab.cli import agents

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps(
                {"choices": [{"message": {"content": "hello from local"}}]}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(agents, "data_dir", lambda: tmp_path)
        monkeypatch.setenv(
            "SANDBOXLAB_LLM_ENDPOINT",
            f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
        )
        monkeypatch.setenv("SANDBOXLAB_LLM_MODEL", "local-test-model")
        result = CliRunner().invoke(
            app,
            ["agents", "run", "local-worker", "--message", "Hello", "--llm", "--json"],
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.output)["agent"]["result"] == "hello from local"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_agents_llm_requires_explicit_configuration(tmp_path, monkeypatch):
    from sandboxlab.cli import agents

    monkeypatch.setattr(agents, "data_dir", lambda: tmp_path)
    monkeypatch.delenv("SANDBOXLAB_LLM_ENDPOINT", raising=False)
    monkeypatch.delenv("SANDBOXLAB_LLM_MODEL", raising=False)
    result = CliRunner().invoke(
        app,
        [
            "agents",
            "run",
            "missing-config-worker",
            "--message",
            "Hello",
            "--llm",
            "--json",
        ],
    )
    assert result.exit_code == 4
    assert "endpoint" in result.output.lower()
