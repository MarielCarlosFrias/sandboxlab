"""Unit tests for the local REST API (spec §14)."""

import pytest

fastapi = pytest.importorskip("fastapi", reason="extra [api] não instalado")

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """App with isolated token store + run store + fake engine."""
    from sandboxlab.report import store

    monkeypatch.setattr(api_app, "token_path", lambda: tmp_path / "api_token")
    (tmp_path / "runs").mkdir()
    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")

    def fake_run(req, **kw):
        from sandboxlab.core.models import (
            Report,
            ReportIsolation,
            ReportRequest,
        )

        rep = Report(
            run_id="apitest1",
            started_at=datetime.now(UTC).isoformat(),
            request=ReportRequest(
                binary=str(req.binary),
                args=req.args,
                profile=req.profile or "strict",
            ),
            isolation=ReportIsolation(level=1, backend="fake"),
        )
        rep.result.exit_code = 0
        rep.output.stdout = "resultado"
        store.save_report(rep)
        return rep

    from sandboxlab.core import engine

    monkeypatch.setattr(engine, "run", fake_run)
    return TestClient(api_app.create_app())


def _auth(client) -> str:
    # token persisted by create_app → read it from the same path logic
    return api_app.token_path().read_text(encoding="utf-8").strip()


def test_requires_token(client):
    assert client.get("/runs").status_code == 401
    assert client.post("/run", json={"binary": "/x"}).status_code == 401


def test_non_ascii_api_token_is_rejected_not_internal_error(client):
    # Header values are byte-oriented; malformed UTF-8 can become non-ASCII
    # after Starlette decodes it as Latin-1. It must still be an auth failure.
    response = client.get("/runs", headers={b"X-API-Token": b"\xe1\xe7"})
    assert response.status_code == 401


def test_run_returns_report(client):
    token = _auth(client)
    prog = api_app.token_path().parent / "prog.py"
    prog.write_text("print('x')")
    r = client.post(
        "/run",
        json={"binary": str(prog), "profile": "strict"},
        headers={"X-API-Token": token},
    )
    assert r.status_code == 200
    data = r.json()
    assert data["result"]["exit_code"] == 0
    assert data["output"]["untrusted"] is True


def test_bearer_token_accepted(client):
    token = _auth(client)
    r = client.get("/runs", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_report_endpoint_404(client):
    token = _auth(client)
    r = client.get("/runs/nao-existe/report", headers={"X-API-Token": token})
    assert r.status_code == 404


def test_ws_logs_requires_token(client):

    _saved = None
    # create one stored run via the run endpoint
    token = _auth(client)
    prog = api_app.token_path().parent / "prog2.py"
    prog.write_text("print('x')")
    client.post("/run", json={"binary": str(prog)}, headers={"X-API-Token": token})
    runs = client.get("/runs", headers={"X-API-Token": token}).json()
    run_id = runs[0]["run_id"]
    with client.websocket_connect(
        f"/runs/{run_id}/logs?token={token}"  # token na URL já não autentica
    ) as ws:
        msg = ws.receive()
        assert msg.get("type") == "websocket.close"
        assert msg.get("code", 4401) == 4401
    with client.websocket_connect(
        f"/runs/{run_id}/logs", headers={"X-API-Token": token}
    ) as ws:
        data = ws.receive_json()
        assert data["untrusted"] is True
        assert data["stdout"] == "resultado"


def test_invalid_network_mode_validation_error(client):
    token = _auth(client)
    prog = api_app.token_path().parent / "prog3.py"
    prog.write_text("print('x')")
    r = client.post(
        "/run",
        json={"binary": str(prog), "network": "wifi"},
        headers={"X-API-Token": token},
    )
    assert r.status_code in (400, 422)
