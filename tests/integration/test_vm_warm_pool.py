"""Real warm-pool reuse, reset, bundle and cancellation acceptance tests."""

from __future__ import annotations

import threading
from datetime import UTC, datetime

import pytest

from sandboxlab.backends import qemu_vm as qemu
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
from sandboxlab.vm.warm_pool import QemuWarmPool, WarmPoolConfig

pytestmark = pytest.mark.needs_vm


def _profile() -> Profile:
    return Profile(
        name="vm-paranoico",
        min_isolation_level=0,
        network=NetworkMode.NONE,
        timeout_s=60,
        memory_mb=256,
    )


def _execute(backend, caps, profile, req, run_id):
    report = Report(
        run_id=run_id,
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(
            binary=str(req.binary),
            args=list(req.args),
            profile="vm-paranoico",
            entrypoint=req.entrypoint,
        ),
        isolation=ReportIsolation(level=0, backend="qemu-microvm"),
    )
    return backend.execute(req, caps, profile, report, Settings())


def test_warm_pool_reuses_vm_and_clears_workdir(tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(store, "runs_dir", lambda: runs)
    monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
    first = tmp_path / "first.sh"
    second = tmp_path / "second.sh"
    first.write_text("#!/bin/sh\nprintf secret > secret.txt\necho first\n")
    second.write_text(
        "#!/bin/sh\nif [ -e secret.txt ]; then echo LEAK; else echo CLEAN; fi\necho second\n"
    )
    first.chmod(0o755)
    second.chmod(0o755)
    caps = get_capabilities(refresh=True)
    pool = QemuWarmPool(
        qemu.image_dir(caps),
        caps,
        _profile(),
        config=WarmPoolConfig(size=1, max_uses=4),
    )
    backend = qemu.QemuVmBackend(warm_pool=pool)
    try:
        pool.start()
        one = _execute(
            backend,
            caps,
            _profile(),
            RunRequest(binary=first, timeout_s=60),
            "warmReuse1",
        )
        two = _execute(
            backend,
            caps,
            _profile(),
            RunRequest(binary=second, timeout_s=60),
            "warmReuse2",
        )
        assert one.result.exit_code == two.result.exit_code == 0
        assert one.vm["boot_ms"] == two.vm["boot_ms"] == 0
        assert one.vm["pool_boot_ms"] == two.vm["pool_boot_ms"]
        assert one.vm["lease_id"] != two.vm["lease_id"]
        assert [entry.path for entry in one.files.created] == ["secret.txt"]
        assert two.files.created == []
        assert "CLEAN" in two.output.stdout
        assert "LEAK" not in two.output.stdout
    finally:
        pool.close()


def test_warm_pool_dynamic_python_and_bundle(tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(store, "runs_dir", lambda: runs)
    monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
    script = tmp_path / "dynamic.py"
    script.write_text(
        "from pathlib import Path\nprint('dynamic-python-ok')\nPath('dynamic-result.txt').write_text('ok')\n"
    )
    bundle = tmp_path / "app"
    (bundle / "bin").mkdir(parents=True)
    (bundle / "data").mkdir()
    (bundle / "bin" / "main.py").write_text(
        "from helper import message\n"
        "from pathlib import Path\n"
        "print(message)\n"
        "print(Path('/bundle/data/message.txt').read_text().strip())\n"
        "Path('bundle-result.txt').write_text('ok')\n"
    )
    (bundle / "bin" / "helper.py").write_text("message = 'bundle-import-ok'\n")
    (bundle / "data" / "message.txt").write_text("bundle-data-ok\n")
    caps = get_capabilities(refresh=True)
    pool = QemuWarmPool(
        qemu.image_dir(caps),
        caps,
        _profile(),
        config=WarmPoolConfig(size=1, max_uses=4),
    )
    backend = qemu.QemuVmBackend(warm_pool=pool)
    try:
        pool.start()
        dynamic = _execute(
            backend,
            caps,
            _profile(),
            RunRequest(binary=script, timeout_s=60),
            "warmDynamic1",
        )
        bundled = _execute(
            backend,
            caps,
            _profile(),
            RunRequest(binary=bundle, entrypoint="bin/main.py", timeout_s=60),
            "warmBundle1",
        )
        assert dynamic.result.exit_code == bundled.result.exit_code == 0
        assert "dynamic-python-ok" in dynamic.output.stdout
        assert "bundle-import-ok" in bundled.output.stdout
        assert "bundle-data-ok" in bundled.output.stdout
        assert bundled.vm["boot_ms"] == 0
    finally:
        pool.close()


def test_warm_pool_cancel_destroys_and_replaces_vm(tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(store, "runs_dir", lambda: runs)
    monkeypatch.setattr(runlog, "runs_dir", lambda: runs)
    program = tmp_path / "slow.sh"
    program.write_text("#!/bin/sh\necho started\nsleep 20\n")
    program.chmod(0o755)
    caps = get_capabilities(refresh=True)
    pool = QemuWarmPool(
        qemu.image_dir(caps),
        caps,
        _profile(),
        config=WarmPoolConfig(size=1, max_uses=4),
    )
    backend = qemu.QemuVmBackend(warm_pool=pool)
    try:
        pool.start()
        old_proc = pool._workers[0]["proc"]
        event = threading.Event()
        timer = threading.Timer(0.4, event.set)
        timer.start()
        try:
            result = _execute(
                backend,
                caps,
                _profile(),
                RunRequest(binary=program, timeout_s=30, cancel_event=event),
                "warmCancel1",
            )
        finally:
            timer.cancel()
        new_proc = pool._workers[0]["proc"]
        assert result.result.exit_code is None
        assert old_proc.poll() is not None
        assert new_proc is not old_proc
        assert pool.stats()["uses"] == [0]
    finally:
        pool.close()
