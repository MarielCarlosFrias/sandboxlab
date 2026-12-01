"""Mounting tests for the web console inside the main API."""

from fastapi.testclient import TestClient

from sandboxlab.api import app as api_app


def test_web_mount_serves_shell_and_requires_token_for_data(tmp_path):
    api_app.token_path = lambda: tmp_path / "api_token"
    with TestClient(api_app.create_app()) as client:
        response = client.get("/web/")
        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "content-security-policy" in response.headers
        assert "X-Content-Type-Options" in response.headers
        assert 'data-tab="policies"' in response.text
        assert 'data-tab="schedule"' in response.text
        assert 'data-tab="agents"' in response.text
        assert 'data-tab="system"' in response.text
        assert 'id="system-selftest"' in response.text
        assert 'id="agent-llm"' in response.text
        assert client.get("/web/jobs").status_code == 401

        token = api_app.token_path().read_text()
        assert (
            client.get("/web/jobs", headers={"X-API-Token": token}).status_code == 200
        )
