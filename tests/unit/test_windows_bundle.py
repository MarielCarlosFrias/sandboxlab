"""Windows Sandbox bundle support (pure parts; not validated on real Windows)."""

import pytest

from sandboxlab.backends.windows_sandbox import (
    WindowsSandboxBackend,
    build_wsb_content,
    sandbox_command,
)
from sandboxlab.core.models import (
    Capabilities,
    Profile,
    Report,
    ReportIsolation,
    ReportRequest,
    RunRequest,
)


def test_wsb_maps_bundle_read_only_and_keeps_output_the_only_writable():
    xml = build_wsb_content(
        r"C:\in", r"C:\out", "cmd /c x", bundle_dir=r"C:\games\mygame"
    )
    assert "<Networking>Disable</Networking>" in xml
    assert xml.count("<ReadOnly>true</ReadOnly>") == 2  # input + bundle
    assert xml.count("<ReadOnly>false</ReadOnly>") == 1  # só a saída
    bundle_pos = xml.index(r"C:\games\mygame")
    out_pos = xml.index(r"C:\out")
    assert "<ReadOnly>true</ReadOnly>" in xml[bundle_pos:out_pos]


def test_wsb_bundle_dir_is_xml_escaped():
    xml = build_wsb_content(r"C:\in", r"C:\out", "cmd /c x", bundle_dir=r"C:\a<b>&c")
    assert r"C:\a<b>&c" not in xml
    assert "C:\\a&lt;b&gt;&amp;c" in xml


def test_sandbox_command_runs_bundle_entry_under_its_mount_name():
    cmd = sandbox_command(
        "run.bat",
        ["--flag"],
        None,
        bundle_mount_name="mygame",
        bundle_entry="bin/run.bat",
    )
    assert "%USERPROFILE%\\Desktop\\mygame\\bin\\run.bat" in cmd
    assert "sandboxlab-out\\stdout.txt" in cmd


def test_sandbox_command_requires_mount_name_with_bundle_entry():
    with pytest.raises(ValueError, match="bundle_mount_name"):
        sandbox_command("x", [], None, bundle_entry="a/b.bat")


def test_execute_maps_bundle_and_never_copies_it(tmp_path, monkeypatch):
    bundle = tmp_path / "mygame"
    (bundle / "bin").mkdir(parents=True)
    exe = bundle / "bin" / "game.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 20)
    (bundle / "data.txt").write_text("data", encoding="utf-8")
    req = RunRequest(binary=bundle, entrypoint="bin/game.exe")

    from sandboxlab.report import store

    (tmp_path / "runs").mkdir()
    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    import sandboxlab.backends.windows_sandbox as wsbmod

    monkeypatch.setattr(wsbmod, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(wsbmod, "windows_sandbox_exe", lambda: "fake.exe")

    written_wsb = {}

    class FakeProc:
        returncode = 0
        pid = 4321

        def communicate(self, timeout=None):
            return b"", b""

        def kill(self):
            pass

    real_write_text = type(bundle / "data.txt").write_text

    def capture_write(self, data, encoding=None):
        if self.suffix == ".wsb":
            written_wsb["xml"] = data
        return real_write_text(self, data, encoding=encoding)

    monkeypatch.setattr(wsbmod.subprocess, "Popen", lambda *a, **k: FakeProc())
    monkeypatch.setattr(type(bundle / "data.txt"), "write_text", capture_write)

    report = Report(
        run_id="wsbbundle1",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary=str(bundle), args=[], profile="windows-sandbox"),
        isolation=ReportIsolation(level=2, backend="windows-sandbox"),
    )
    out = WindowsSandboxBackend().execute(
        req,
        Capabilities(platform="win32", windows_sandbox=True),
        Profile(name="windows-sandbox", max_processes=0),
        report,
    )
    assert out.result.exit_code is None
    xml = written_wsb["xml"]
    assert str(bundle) in xml  # a pasta do jogo é mapeada, não copiada
    assert "<ReadOnly>true</ReadOnly>" in xml
    assert "mygame\\bin\\game.exe" in xml
