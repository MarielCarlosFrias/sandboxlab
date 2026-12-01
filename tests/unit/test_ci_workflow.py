"""Static checks for the reproducible CI workflow and local runner."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/advanced-platform.yml"
SCRIPT = ROOT / "scripts/ci_local.sh"


def test_workflow_has_expected_platform_jobs_and_read_only_permissions():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "contents: read" in text
    assert "cancel-in-progress: true" in text
    for job in ("test:", "vm:", "minisign:", "podman:", "windows:"):
        assert job in text
    assert "windows-latest" in text
    assert "podman pull docker.io/library/alpine:3.20" in text
    assert "sandboxlab vm selftest" in text
    assert "secrets." not in text
    assert "curl " not in text and "wget " not in text


def test_local_ci_script_is_valid_and_covers_quality_gates():
    assert SCRIPT.is_file()
    completed = subprocess.run(["bash", "-n", str(SCRIPT)], check=False)
    assert completed.returncode == 0
    text = SCRIPT.read_text(encoding="utf-8")
    assert "-m ruff check src tests" in text
    assert "-m ruff format --check src tests" in text
    assert "-m pytest" in text
    assert "-m build --wheel --sdist" in text
