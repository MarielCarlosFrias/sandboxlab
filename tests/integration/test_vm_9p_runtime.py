"""Real 9p dynamic-runtime and bundle acceptance tests."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sandboxlab.backends.qemu_vm import QemuVmBackend
from sandboxlab.core import runlog
from sandboxlab.core.models import (
    NetworkMode,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)
from sandboxlab.core.settings import Settings
from sandboxlab.probe import get_capabilities
from sandboxlab.report import store

pytestmark = pytest.mark.needs_vm


def _execute(req: RunRequest, run_id: str):
    report = Report(
        run_id=run_id,
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(binary=str(req.binary), args=[], profile="vm-paranoico"),
        isolation=ReportIsolation(level=0, backend="qemu-microvm"),
    )
    profile = Profile(
        name="vm-paranoico",
        min_isolation_level=0,
        network=NetworkMode.NONE,
        timeout_s=60,
        memory_mb=256,
    )
    return QemuVmBackend().execute(
        req, get_capabilities(refresh=True), profile, report, Settings()
    )


def test_dynamic_python_runs_without_base64(tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(store, "runs_dir", lambda: runs)
    monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
    program = tmp_path / "dynamic.py"
    program.write_text(
        "import json\nimport sys\n"
        "print('DYNAMIC_9P_OK')\n"
        "print('EXEC=' + sys.executable)\n"
        "print('JSON=' + json.dumps({'ok': True}))\n",
        encoding="utf-8",
    )

    result = _execute(
        RunRequest(binary=program, profile="vm-paranoico", timeout_s=60),
        "dynamic9p1",
    )

    assert result.result.exit_code == 0, result.output.stderr
    assert "DYNAMIC_9P_OK" in result.output.stdout
    assert "EXEC=/usr/bin/python3" in result.output.stdout
    assert 'JSON={"ok": true}' in result.output.stdout
    assert result.vm["payload_transport"] == "9p"
    assert result.vm["transport"] == "9p+vsock"


def test_bundle_entrypoint_imports_package_and_reads_data(tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(store, "runs_dir", lambda: runs)
    monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
    bundle = tmp_path / "app"
    (bundle / "bin").mkdir(parents=True)
    (bundle / "lib" / "proofpkg").mkdir(parents=True)
    (bundle / "data").mkdir()
    entry = bundle / "bin" / "entrypoint.py"
    entry.write_text(
        "import sys\nfrom pathlib import Path\n"
        "root = Path(__file__).resolve().parents[1]\n"
        "sys.path.insert(0, str(root / 'lib'))\n"
        "from proofpkg.message import MESSAGE\n"
        "text = (root / 'data' / 'message.txt').read_text().strip()\n"
        "assert MESSAGE == text == 'nested structure preserved'\n"
        "print('BUNDLE_ENTRYPOINT_OK')\n"
        "print('BUNDLE_IMPORT_AND_DATA=' + text)\n"
        "(Path('/work') / 'bundle-result.txt').write_text('ok')\n",
        encoding="utf-8",
    )
    entry.chmod(0o755)
    (bundle / "lib" / "proofpkg" / "__init__.py").write_text("", encoding="utf-8")
    (bundle / "lib" / "proofpkg" / "message.py").write_text(
        "MESSAGE = 'nested structure preserved'\n", encoding="utf-8"
    )
    (bundle / "data" / "message.txt").write_text(
        "nested structure preserved\n", encoding="utf-8"
    )

    result = _execute(
        RunRequest(
            binary=bundle,
            entrypoint="bin/entrypoint.py",
            profile="vm-paranoico",
            timeout_s=60,
        ),
        "bundle9p1",
    )

    assert result.result.exit_code == 0, result.output.stderr
    assert "BUNDLE_ENTRYPOINT_OK" in result.output.stdout
    assert "BUNDLE_IMPORT_AND_DATA=nested structure preserved" in result.output.stdout
    assert result.vm["payload_transport"] == "9p"
    assert any(entry.path == "bundle-result.txt" for entry in result.files.created)
