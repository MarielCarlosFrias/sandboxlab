"""WSL2 bundle support: pure tar helpers and fail-closed planning."""

import io
import tarfile
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest

from sandboxlab.backends import wsl as wm
from sandboxlab.backends.base import RunContext
from sandboxlab.core.errors import InvalidRequestError
from sandboxlab.core.models import Capabilities, Profile, RunRequest


def _bundle(tmp_path: Path) -> Path:
    root = tmp_path / "myapp"
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "run.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (root / "data.txt").write_text("dados", encoding="utf-8")
    return root


def test_build_bundle_tar_contains_files_and_skips_symlinks(tmp_path):
    root = _bundle(tmp_path)
    (root / "link").symlink_to(root / "data.txt")
    blob = wm.build_bundle_tar(root)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as tar:
        names = tar.getnames()
    assert "bin/run.sh" in names
    assert "data.txt" in names
    assert "link" not in names


def test_bundle_has_symlinks_detects_links(tmp_path):
    root = _bundle(tmp_path)
    assert wm.bundle_has_symlinks(root) is False
    (root / "link").symlink_to(root / "data.txt")
    assert wm.bundle_has_symlinks(root) is True


def test_wsl_execute_bundle_plans_sandbox_bundle_entry(tmp_path, monkeypatch):
    root = _bundle(tmp_path)
    req = RunRequest(binary=root, entrypoint="bin/run.sh")

    calls = []

    def fake_wsl(argv, timeout_s=30, stdin_data=None):
        calls.append((argv, stdin_data))
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(wm, "_wsl", fake_wsl)
    monkeypatch.setattr(wm.shutil, "which", lambda n: "wsl.exe")

    backend = wm.WslBackend()
    ctx = RunContext(
        run_id="wslbundle1",
        workdir=PurePosixPath("/tmp/sandboxlab-wslbundle1"),
        sandbox_dir=PurePosixPath("/tmp/sandboxlab-wslbundle1/input"),
        writable_dir=PurePosixPath("/tmp/sandboxlab-wslbundle1/work"),
    )
    # replicate the planning branch of execute() without running QEMU/WSL
    from sandboxlab.core.bundle import detect_entrypoint, is_bundle

    assert is_bundle(req.binary)
    entry_rel = detect_entrypoint(req.binary, req.entrypoint)
    assert entry_rel.as_posix() == "bin/run.sh"
    ctx.extra["bundle_entry"] = entry_rel.as_posix()
    ctx.extra["program_argv"] = wm.program_argv(
        wm.detect_program_kind(req.binary / entry_rel),
        req,
        entry="/sandbox/bundle/bin/run.sh",
    )
    assert ctx.extra["program_argv"][0] == "/sandbox/bundle/bin/run.sh"
    backend._push(req, ctx)
    tar_calls = [
        c for c in calls if c[1] is not None and b"bin/run.sh" in (c[1] or b"")
    ]
    assert tar_calls, "bundle tar must be streamed into the distro"
    assert any("tar -xf -" in " ".join(c[0]) for c in calls)


def test_wsl_rejects_bundle_with_symlinks(tmp_path, monkeypatch):
    root = _bundle(tmp_path)
    (root / "evil").symlink_to("/etc/passwd")
    req = RunRequest(binary=root, entrypoint="bin/run.sh")
    monkeypatch.setattr(wm.shutil, "which", lambda n: "wsl.exe")
    monkeypatch.setattr(wm, "_wsl", lambda *a, **k: SimpleNamespace(returncode=0))
    from sandboxlab.core.models import Report, ReportIsolation, ReportRequest

    report = Report(
        run_id="wslsymlink",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary=str(root), args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="wsl2-bwrap"),
    )
    with pytest.raises(InvalidRequestError, match="ligações simbólicas"):
        wm.WslBackend().execute(
            req,
            Capabilities(platform="win32", wsl2=True),
            Profile(name="strict"),
            report,
        )
