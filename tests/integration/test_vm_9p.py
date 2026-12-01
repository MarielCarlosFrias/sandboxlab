"""Real 9p transport integration through the public core engine.

These tests use the installed image, never build or replace it. Until an image
with a reviewed 9p manifest is installed they skip explicitly; unit tests and
the separate temporary-image evidence cover development before that rebuild.
"""

from pathlib import Path

import pytest

from sandboxlab.backends.qemu_vm import _select_9p, image_dir
from sandboxlab.core.engine import run as core_run
from sandboxlab.core.models import RunRequest
from sandboxlab.probe import get_capabilities

pytestmark = pytest.mark.needs_vm


def _require_9p() -> None:
    caps = get_capabilities(refresh=True)
    image = image_dir(caps)
    if image is None:
        pytest.skip("imagem microVM indisponível")
    enabled, reason = _select_9p(image, caps)
    if not enabled:
        pytest.skip(f"transporte 9p indisponível: {reason}")


def _assert_9p_report(report) -> None:
    assert report.vm is not None
    assert report.vm["transport"] == "9p+vsock"
    assert report.vm["control_transport"] == "vsock"
    assert report.vm["payload_transport"] == "9p"
    mounts = report.vm["mounts"]
    assert {m["tag"] for m in mounts} == {"hostusr", "payload", "bundle"}
    assert all(m["readonly"] is True for m in mounts)
    assert all(m["transport"] == "9p" for m in mounts)


def test_vm_9p_dynamic_python_over_8mib_and_erofs(tmp_path):
    _require_9p()
    program = tmp_path / "dynamic.py"
    program.write_bytes(
        b"#"
        + b"x" * (9 * 1024 * 1024)
        + b"""
import os, sys
print("DYNAMIC_9P_OK", sys.version.split()[0])
print("PAYLOAD_SIZE", os.path.getsize(__file__))
for path, label in [("/usr/sandboxlab-test-must-not-write", "USR"), ("/sandbox/sandboxlab-test-must-not-write", "PAYLOAD")]:
    try:
        open(path, "w").close()
        print(label + "_WRITE_UNEXPECTED")
    except OSError as exc:
        print(label + "_WRITE_ERRNO", exc.errno)
"""
    )
    sentinel = Path("/usr/sandboxlab-test-must-not-write")
    assert not sentinel.exists()

    report = core_run(
        RunRequest(
            binary=program,
            profile="vm-paranoico",
            timeout_s=60,
            memory_mb=256,
        )
    )

    _assert_9p_report(report)
    assert report.result.exit_code == 0, report.output.stderr
    assert "DYNAMIC_9P_OK" in report.output.stdout
    assert "USR_WRITE_ERRNO 30" in report.output.stdout
    assert "PAYLOAD_WRITE_ERRNO 30" in report.output.stdout
    assert program.stat().st_size > 8 * 1024 * 1024
    assert not sentinel.exists()


def test_vm_9p_bundle_preserves_entrypoint_layout_and_readonly(tmp_path):
    _require_9p()
    bundle = tmp_path / "bundle"
    (bundle / "bin").mkdir(parents=True)
    (bundle / "lib/proofpkg").mkdir(parents=True)
    (bundle / "data").mkdir()
    (bundle / "lib/proofpkg/__init__.py").write_text("")
    (bundle / "lib/proofpkg/message.py").write_text(
        "MESSAGE = 'BUNDLE_IMPORT_OK'\n", encoding="utf-8"
    )
    (bundle / "data/message.txt").write_text("BUNDLE_DATA_OK\n", encoding="utf-8")
    (bundle / "bin/entrypoint.py").write_text(
        """import sys
sys.path.insert(0, "/bundle/lib")
from proofpkg.message import MESSAGE
print("BUNDLE_ENTRYPOINT_OK", __file__)
print(MESSAGE)
print("BUNDLE_DATA", open("/bundle/data/message.txt").read().strip())
try:
    open("/bundle/data/must-not-write", "w").close()
    print("BUNDLE_WRITE_UNEXPECTED")
except OSError as exc:
    print("BUNDLE_WRITE_ERRNO", exc.errno)
"""
    )

    report = core_run(
        RunRequest(
            binary=bundle,
            entrypoint="bin/entrypoint.py",
            profile="vm-paranoico",
            timeout_s=60,
            memory_mb=256,
        )
    )

    _assert_9p_report(report)
    assert report.result.exit_code == 0, report.output.stderr
    assert "BUNDLE_ENTRYPOINT_OK /bundle/bin/entrypoint.py" in report.output.stdout
    assert "BUNDLE_IMPORT_OK" in report.output.stdout
    assert "BUNDLE_DATA BUNDLE_DATA_OK" in report.output.stdout
    assert "BUNDLE_WRITE_ERRNO 30" in report.output.stdout
    assert not (bundle / "data/must-not-write").exists()
