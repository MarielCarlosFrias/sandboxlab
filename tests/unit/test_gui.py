"""GUI unit tests (spec §15) — run offscreen, no display needed.

The worker/thread logic is tested by calling the worker's run() directly
(direct signal connections fire synchronously), so no event loop is needed.
"""

import pytest

pytest.importorskip("PySide6", reason="PySide6 não instalado (extra [gui])")

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from datetime import UTC

from PySide6.QtWidgets import QApplication

from sandboxlab.core.models import (
    Capabilities,
    FileEntry,
    NetworkMode,
    Report,
    ReportIsolation,
    ReportReplay,
    ReportRequest,
    RiskLevel,
    RiskReport,
    RunRequest,
    SyscallTraceRecord,
)


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


@pytest.fixture
def window(qapp, monkeypatch):
    """MainWindow without the background probe thread."""
    from sandboxlab.gui.main_window import MainWindow

    monkeypatch.setattr(MainWindow, "_start_probe", lambda self, refresh: None)
    w = MainWindow()
    yield w
    # Off-screen tests have no event loop, so queued quit()s never run:
    # stop timers + worker threads HERE, deterministically, then close.
    for timer in (getattr(w, "_timer", None), getattr(w, "_log_timer", None)):
        if timer is not None:
            timer.stop()
    for thread in (w._run_thread, w._probe_thread):
        if thread is None:
            continue
        if thread.isRunning():
            thread.quit()
            thread.wait(5000)
    w.close()


def _report() -> Report:
    rep = Report(
        run_id="gui123",
        started_at="2026-01-01T00:00:00+00:00",
        request=ReportRequest(binary="/x/prog.py", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
        risk=RiskReport(level=RiskLevel.LOW, reasons=["sem sinais hostis"]),
    )
    rep.result.exit_code = 0
    rep.files.created = [FileEntry(path="f.txt", size_bytes=10, sha256="a" * 64)]
    rep.output.stdout = "olá do sandbox"
    rep.output.stderr = "erro do sandbox"
    rep.resources.peak_memory_mb = 12.5
    return rep


def test_window_has_four_tabs(window):
    tabs = window.centralWidget()
    names = [tabs.tabText(i) for i in range(tabs.count())]
    assert names == ["Executar", "Resultado", "Histórico", "Sistema"]


def test_profiles_loaded_into_combo(window):
    items = [
        window.profile_combo.itemText(i) for i in range(window.profile_combo.count())
    ]
    assert "strict" in items and "vm-paranoico" in items


def test_windows_profile_omits_cpu_and_rejects_unsupported(window, monkeypatch):
    captured = _capture_requests(monkeypatch)

    class _Dummy:
        def connect(self, *args, **kwargs):
            pass

    class FakeWorker:
        def __init__(self, request, run_id=None):
            self.finished_report = _Dummy()
            self.failed = _Dummy()

        def moveToThread(self, thread):
            pass

        def run(self):
            pass

    monkeypatch.setattr("sandboxlab.gui.main_window.RunWorker", FakeWorker)
    window.binary_edit.setText("/x/prog.exe")
    window.profile_combo.setCurrentText("windows-sandbox")
    assert not window.cpu_slider.isEnabled()
    window._start_run()
    assert captured[0]["cpu_percent"] is None
    stop_run_thread(window)

    window.monitor_check.setChecked(True)
    window.run_button.setEnabled(True)
    window._start_run()
    assert len(captured) == 1
    assert "monitor_syscalls" in window.run_status.text()


def test_windows_profile_has_backend_tooltip(window):
    from PySide6.QtCore import Qt

    index = window.profile_combo.findText("windows-sandbox")
    assert index >= 0
    assert "Windows Sandbox" in window.profile_combo.itemData(index, Qt.ToolTipRole)


def test_default_profile_is_selected(window, monkeypatch):
    from sandboxlab.core.settings import Settings

    monkeypatch.setattr(
        Settings,
        "load",
        classmethod(lambda cls: Settings(default_profile="vm-paranoico")),
    )

    window._load_profiles()

    assert window.profile_combo.currentText() == "vm-paranoico"
    assert window.run_button.isEnabled()


def test_invalid_settings_disable_run(window, monkeypatch):
    from sandboxlab.core.settings import Settings, SettingsError

    def broken(cls):
        raise SettingsError("JSON inválido")

    monkeypatch.setattr(Settings, "load", classmethod(broken))

    window._load_profiles()

    assert not window.run_button.isEnabled()
    assert "JSON inválido" in window.statusBar().currentMessage()


def test_probe_updates_adaptive_limits(window):
    caps = Capabilities(
        platform="linux",
        bwrap=True,
        bwrap_works=True,
        cgroups_v2=True,
        seccomp=True,
        ram_total_mb=8000,
        ram_available_mb=4000,
        cpu_count=4,
    )
    window._on_probe(caps)
    assert window.memory_slider.maximum() == 6000  # 75% da RAM
    assert window.memory_slider.value() == 1000  # 25% do disponível
    assert "nível de isolamento" in window.level_label.text().lower()


def test_worker_emits_report(qapp, monkeypatch):
    from sandboxlab.gui.worker import RunWorker

    rep = _report()
    from sandboxlab.core import engine

    monkeypatch.setattr(engine, "run", lambda req, **kw: rep)
    worker = RunWorker(RunRequest(binary="/x/prog.py"))
    results = []
    worker.finished_report.connect(lambda r: results.append(r))
    worker.run()
    assert results and results[0].run_id == "gui123"


def test_worker_emits_failure_with_exit_code(qapp, monkeypatch):
    from sandboxlab.core import engine
    from sandboxlab.core.errors import IsolationUnavailableError
    from sandboxlab.gui.worker import RunWorker

    def boom(req, **kw):
        raise IsolationUnavailableError("sem isolamento")

    monkeypatch.setattr(engine, "run", boom)
    worker = RunWorker(RunRequest(binary="/x/prog.py"))
    failures = []
    worker.failed.connect(lambda msg, code: failures.append((msg, code)))
    worker.run()
    assert failures and failures[0][1] == 3


def test_show_report_populates_result_tab(window):
    window._show_report(_report())
    assert "gui123" in window.summary_label.text()
    assert window.files_tree.topLevelItemCount() >= 1
    assert "olá do sandbox" in window.stdout_text.toPlainText()
    assert "erro do sandbox" in window.stderr_text.toPlainText()
    assert "Recursos" in window.resources_label.text()
    assert window.save_report_button.isEnabled()
    assert window.copy_report_button.isEnabled()
    assert window.open_report_button.isEnabled()


def test_append_live_output_moves_cursor_without_qt_enum_error(window):
    window._append_log_line("stdout", "olá".encode())
    window._append_log_line("stderr", b"aviso")
    assert "olá" in window.stdout_text.toPlainText()
    assert "aviso" in window.stderr_text.toPlainText()
    assert window.stdout_text.textCursor().atEnd()


def test_result_tab_separates_live_output_and_diagnostics(window):
    assert [
        window.result_tabs.tabText(i) for i in range(window.result_tabs.count())
    ] == [
        "Saída ao vivo",
        "Diagnóstico",
    ]
    assert [
        window.diagnostic_tabs.tabText(i) for i in range(window.diagnostic_tabs.count())
    ] == ["Ficheiros", "Syscalls", "Rede", "Replay", "Estática", "Comparação"]


def test_comparison_result_opens_diagnostic_page(window):
    window._on_comparison(
        {
            "left_run_id": "base1",
            "right_run_id": "new2",
            "classification": "changed",
            "complete": True,
            "identical": False,
        }
    )
    assert window.centralWidget().currentIndex() == 1
    assert window.result_tabs.currentIndex() == 1
    assert window.diagnostic_tabs.currentWidget() is window.comparison_page
    assert "changed" in window.comparison_summary.text()
    assert "não prova de reprodutibilidade" in window.comparison_summary.text()
    assert '"left_run_id": "base1"' in window.comparison_text.toPlainText()


def test_comparison_worker_emits_structured_result(qapp, monkeypatch):
    from sandboxlab.gui.main_window import ComparisonWorker

    monkeypatch.setattr(
        "sandboxlab.report.store.load_report", lambda run_id: {"run_id": run_id}
    )

    def compare(left, right):
        return {
            "left_run_id": left["run_id"],
            "right_run_id": right["run_id"],
            "classification": "identical",
            "complete": True,
        }

    monkeypatch.setattr("sandboxlab.core.analysis.compare_reports", compare)
    worker = ComparisonWorker("base1", "new2")
    compared = []
    failures = []
    worker.compared.connect(compared.append)
    worker.failed.connect(failures.append)
    worker.run()
    assert not failures
    assert compared[0]["classification"] == "identical"
    assert compared[0]["left_run_id"] == "base1"
    assert compared[0]["right_run_id"] == "new2"


def test_history_requires_exactly_two_runs_for_comparison(window):
    from PySide6.QtCore import QItemSelectionModel

    window._fill_history(
        [
            {
                "run_id": "run1",
                "started_at": "2026-01-01T00:00:00Z",
                "binary": "/x/a",
                "profile": "strict",
                "exit_code": 0,
                "risk": "low",
            },
            {
                "run_id": "run2",
                "started_at": "2026-01-02T00:00:00Z",
                "binary": "/x/a",
                "profile": "strict",
                "exit_code": 0,
                "risk": "low",
            },
        ]
    )
    model = window.history_table.selectionModel()
    for row in (0, 1):
        model.select(
            window.history_table.model().index(row, 0),
            QItemSelectionModel.SelectionFlag.Select
            | QItemSelectionModel.SelectionFlag.Rows,
        )
    window._update_compare_selection()
    assert len(window._selected_run_ids()) == 2
    assert window.compare_history_btn.isEnabled()


def test_run_failure_is_visible_in_result_tab(window):
    window._on_run_failed("isolamento indisponível", 3)
    assert window.centralWidget().currentIndex() == 1
    assert window.result_tabs.currentIndex() == 0
    assert "falhou" in window.summary_label.text()
    assert "isolamento indisponível" in window.context_label.text()
    assert not window.save_report_button.isEnabled()


def test_run_tab_has_the_fields_a_developer_needs(window):
    """Args, entry point, input files and the cancel button (§15)."""
    assert window.args_edit is not None
    assert window.entrypoint_edit is not None
    assert window.inputs_list is not None
    assert window.cancel_button is not None
    assert window.cancel_button.isEnabled() is False


def _capture_requests(monkeypatch) -> list:
    """Capture the kwargs the GUI puts into the RunRequest."""
    from sandboxlab.core import models

    captured: list = []
    real = models.RunRequest

    def spy(**kwargs):
        captured.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(models, "RunRequest", spy)
    return captured


def stop_run_thread(window) -> None:
    """Stop a run thread deterministically (off-screen: no event loop).

    Between two runs in the same window test, the first QThread would
    otherwise stay alive with no reference to it — a leak that surfaces as
    "QThread: Destroyed while thread is still running".
    """
    thread = getattr(window, "_run_thread", None)
    if thread is None:
        return
    for timer in (getattr(window, "_timer", None), getattr(window, "_log_timer", None)):
        if timer is not None:
            timer.stop()
    if thread.isRunning():
        thread.quit()
        thread.wait(5000)


def test_gui_builds_a_valid_request_from_the_form(window, monkeypatch):
    """The form must produce a VALID RunRequest (regression: timeout 0).

    The timeout spinbox uses 0 = "the profile decides" → the request
    must carry None, not 0 (the model refuses 0).
    """

    captured = _capture_requests(monkeypatch)

    class _Dummy:
        def connect(self, *args, **kwargs):
            pass

    class FakeWorker:
        def __init__(self, request, run_id=None):
            self.finished_report = _Dummy()
            self.failed = _Dummy()

        def moveToThread(self, thread):
            pass

        def run(self):
            pass

    monkeypatch.setattr("sandboxlab.gui.main_window.RunWorker", FakeWorker)
    window.binary_edit.setText("/x/prog.py")
    window.timeout_spin.setValue(0)
    window._last_report = _report()
    window.save_report_button.setEnabled(True)
    window.stdout_text.setPlainText("resultado antigo")
    window._start_run()
    assert window.centralWidget().currentIndex() == 1
    assert window.result_tabs.currentIndex() == 0
    assert window._last_report is None
    assert window.stdout_text.toPlainText() == ""
    assert not window.save_report_button.isEnabled()
    assert window._run_id in window.summary_label.text()
    assert captured[0]["timeout_s"] is None  # 0 = the profile decides
    assert captured[0]["monitor_syscalls"] is False
    assert captured[0]["share_display"] is False
    # NOTE: the spy builds a REAL RunRequest, so an invalid value (0)
    # would already have raised here.

    # An explicit value is always honoured.
    window.run_button.setEnabled(True)  # a run is "in flight"
    window.timeout_spin.setValue(42)
    # A second run must never orphan the previous worker thread (in a real
    # window _start_run is only reachable after the first run finished).
    stop_run_thread(window)
    window._start_run()
    assert captured[1]["timeout_s"] == 42


def test_gui_monitor_and_display_flags_reach_the_request(window, monkeypatch):
    captured = _capture_requests(monkeypatch)

    class _Dummy:
        def connect(self, *args, **kwargs):
            pass

    class FakeWorker:
        def __init__(self, request, run_id=None):
            self.finished_report = _Dummy()
            self.failed = _Dummy()

        def moveToThread(self, thread):
            pass

        def run(self):
            pass

    monkeypatch.setattr("sandboxlab.gui.main_window.RunWorker", FakeWorker)
    window.binary_edit.setText("/x/prog.py")
    window.monitor_check.setChecked(True)
    window.display_check.setChecked(True)
    window._start_run()
    assert captured[0]["monitor_syscalls"] is True
    assert captured[0]["share_display"] is True


def test_cancel_button_sets_the_cancel_event(window):
    import threading

    window._cancel = threading.Event()
    window._cancel_run()
    assert window._cancel.is_set()


def test_history_tab_lists_saved_runs(window, tmp_path, monkeypatch):
    from sandboxlab.report import store

    monkeypatch.setattr(store, "runs_dir", lambda: tmp_path / "runs")
    from datetime import datetime

    from sandboxlab.core.models import Report as R

    rep = R(
        run_id="hist1",
        started_at=datetime.now(UTC).isoformat(),
        request=ReportRequest(binary="/x/p", args=[], profile="strict"),
        isolation=ReportIsolation(level=1, backend="bwrap"),
    )
    store.save_report(rep)
    window._refresh_history()
    assert window.history_table.rowCount() == 1
    assert window.history_table.item(0, 0).text() == "hist1"


def test_light_mode_uses_brief_detail(window):
    window.light_check.setChecked(True)
    assert window.light_mode is True


def test_show_report_shows_explanation_and_static(window):
    rep = _report()
    rep.static = {
        "kind": "python",
        "size_bytes": 42,
        "sha256": "c" * 64,
        "indicators": [],
        "urls": [],
        "ips": [],
    }
    rep.explanation = ["Criou 1 ficheiro no sandbox."]
    window._show_report(rep)
    assert "Criou 1 ficheiro" in window.explanation_label.text()
    assert "python" in window.static_text.toPlainText()
    assert "c" * 64 in window.static_text.toPlainText()


def test_analyze_windows_file_on_linux_does_not_run(window, tmp_path, monkeypatch):
    exe = tmp_path / "prog.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 128)
    window.binary_edit.setText(str(exe))
    window.monitor_check.setChecked(False)
    window._analyze_and_run()
    # Não executou: o botão continua ativo e o monitor não foi mexido.
    assert window.run_button.isEnabled()
    assert window.monitor_check.isChecked() is False
    assert "Analisado sem executar" in window.run_status.text()
    assert "pe" in window.static_text.toPlainText().lower()


def test_drag_paths_only_local_files(window):
    from PySide6.QtCore import QMimeData, QUrl

    mime = QMimeData()
    mime.setUrls(
        [QUrl.fromLocalFile("/tmp/prog.exe"), QUrl("https://exemplo.invalid/x")]
    )
    assert window._paths_from_mime(mime) == ["/tmp/prog.exe"]


def test_result_tab_shows_replay_network_and_trace(window):
    rep = _report()
    rep.replay = ReportReplay(
        command=["sandboxlab", "run", "/x/prog.py"],
        replay="sandboxlab run /x/prog.py",
        binary_sha256="b" * 64,
    )
    rep.network.mode = NetworkMode.NONE
    rep.syscalls_trace = [
        SyscallTraceRecord(name="openat", args='"/etc/shadow"', errno="EACCES", count=2)
    ]
    window._show_report(rep)
    assert "sandboxlab run /x/prog.py" in window.replay_text.toPlainText()
    assert window.trace_table.rowCount() == 1
    assert "Rede: none" in window.context_label.text()
    assert "b" * 64 in window.replay_text.toPlainText()


def test_advanced_options_really_collapse_and_expand(window):
    window._advanced_group.setChecked(False)
    assert window.network_combo.isHidden()
    window._advanced_group.setChecked(True)
    assert not window.network_combo.isHidden()


def test_danger_banner_tracks_weak_options(window):
    window.display_check.setChecked(True)
    assert not window.danger_banner.isHidden()
    assert "isolamento" in window.danger_banner.text().lower()
    window.display_check.setChecked(False)
    assert window.danger_banner.isHidden()


def test_close_requests_cancellation(window):
    import threading

    window._cancel = threading.Event()
    window.close()
    assert window._cancel.is_set()


def test_advanced_options_reach_request(window, monkeypatch):
    captured = _capture_requests(monkeypatch)

    class _Dummy:
        def connect(self, *args, **kwargs):
            pass

    class FakeWorker:
        def __init__(self, request, run_id=None):
            self.finished_report = _Dummy()
            self.failed = _Dummy()

        def moveToThread(self, thread):
            pass

        def run(self):
            pass

    monkeypatch.setattr("sandboxlab.gui.main_window.RunWorker", FakeWorker)
    window.binary_edit.setText("/x/prog.py")
    window._advanced_group.setChecked(True)
    window.network_combo.setCurrentText("loopback")
    window.processes_spin.setValue(32)
    window._start_run()
    assert captured[0]["network"] == "loopback"
    assert captured[0]["max_processes"] == 32
    stop_run_thread(window)


def test_picker_resolves_selected_linux_symlink(window, tmp_path, monkeypatch):
    target = tmp_path / "programa"
    target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    target.chmod(0o755)
    link = tmp_path / "atalho"
    link.symlink_to(target)
    monkeypatch.setattr(
        "sandboxlab.gui.main_window.QFileDialog.getOpenFileName",
        lambda *args, **kwargs: (str(link), "Programas e scripts (*)"),
    )
    window._pick_binary()
    assert window.binary_edit.text() == str(target)
    assert "Symlink resolvido" in window.statusBar().currentMessage()


def test_save_output_writes_stdout_and_stderr(window, tmp_path, monkeypatch):
    target = tmp_path / "saida.txt"
    monkeypatch.setattr(
        "sandboxlab.gui.main_window.QFileDialog.getSaveFileName",
        lambda *args, **kwargs: (str(target), "Texto (*.txt)"),
    )
    window.stdout_text.setPlainText("olá Linux")
    window.stderr_text.setPlainText("aviso")
    window._save_output()
    data = target.read_text(encoding="utf-8")
    assert "===== stdout =====" in data
    assert "olá Linux" in data
    assert "===== stderr =====" in data
    assert "aviso" in data


def test_open_report_folder_uses_validated_run_directory(window, tmp_path, monkeypatch):
    from PySide6 import QtGui

    from sandboxlab.core import runlog

    monkeypatch.setattr(runlog, "run_dir", lambda run_id: tmp_path)
    opened = []
    monkeypatch.setattr(
        QtGui.QDesktopServices,
        "openUrl",
        lambda url: opened.append(url) or True,
    )
    window._last_report = _report()
    window._open_report_folder()
    assert opened[0].toLocalFile() == str(tmp_path)


def test_form_state_does_not_persist_arguments(window, monkeypatch):
    saved = {}

    class FakeSettings:
        def setValue(self, key, value):
            saved[key] = value

        def sync(self):
            pass

    monkeypatch.setattr(window, "_settings", lambda: FakeSettings())
    window.args_edit.setText("--password secreto")
    window._save_form_state()
    assert "args" not in saved
    assert saved["binary"] == window.binary_edit.text()
