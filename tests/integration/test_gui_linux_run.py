"""Real Linux executable through the desktop GUI (offscreen)."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("PySide6", reason="PySide6 não instalado (extra [gui])")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication

pytestmark = pytest.mark.needs_bwrap


def _window(monkeypatch):
    from sandboxlab.gui.main_window import MainWindow

    monkeypatch.setattr(MainWindow, "_start_probe", lambda self, refresh: None)
    monkeypatch.setattr(MainWindow, "_save_form_state", lambda self: None)
    app = QApplication.instance() or QApplication([])
    return app, MainWindow()


def _wait_for_report(window):
    loop = QEventLoop()
    seen = {"live_before_done": False}

    def poll():
        if (
            "linha ao vivo" in window.stdout_text.toPlainText()
            and window._last_report is None
        ):
            seen["live_before_done"] = True
        if window._last_report is not None:
            loop.quit()

    timer = QTimer()
    timer.setInterval(50)
    timer.timeout.connect(poll)
    timer.start()
    QTimer.singleShot(20_000, loop.quit)
    loop.exec()
    timer.stop()
    return seen["live_before_done"]


def test_linux_executable_switches_to_result_and_shows_output(monkeypatch):
    app, window = _window(monkeypatch)
    # Este host fornece /bin/echo como symlink; o motor exige o ficheiro real.
    window.binary_edit.setText(str(Path("/bin/echo").resolve(strict=True)))
    window.args_edit.setText('"olá GUI Linux"')
    window.profile_combo.setCurrentText("strict")
    window._start_run()

    # A mudança acontece antes do fim: stdout/stderr ficam visíveis durante a run.
    assert window.centralWidget().currentIndex() == 1
    assert window.result_tabs.currentIndex() == 0
    assert "em curso" in window.summary_label.text()

    _wait_for_report(window)

    try:
        report = window._last_report
        assert report is not None, (
            "a execução real não terminou dentro de 20 s: "
            f"status={window.run_status.text()!r}; "
            f"context={window.context_label.text()!r}; "
            f"thread_running={window._run_thread.isRunning()}"
        )
        assert report.sandboxlab_exit_code == 0
        assert report.result.exit_code == 0
        assert "olá GUI Linux" in window.stdout_text.toPlainText()
        assert report.run_id in window.summary_label.text()
        assert window.centralWidget().currentIndex() == 1
        assert window.save_report_button.isEnabled()
    finally:
        window.close()
        app.processEvents()


def test_live_stdout_appears_before_linux_process_finishes(tmp_path, monkeypatch):
    if shutil.which("cc") is None:
        pytest.skip("compilador C indisponível")
    source = tmp_path / "live.c"
    source.write_text(
        "#include <stdio.h>\n"
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "  setvbuf(stdout, NULL, _IONBF, 0);\n"
        '  puts("linha ao vivo");\n'
        "  usleep(1200000);\n"
        '  puts("fim da execucao");\n'
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    executable = tmp_path / "live"
    subprocess.run(
        ["cc", "-O2", str(source), "-o", str(executable)],
        check=True,
        capture_output=True,
    )
    app, window = _window(monkeypatch)
    window.binary_edit.setText(str(executable))
    window.profile_combo.setCurrentText("strict")
    window._start_run()
    assert window.centralWidget().currentIndex() == 1
    assert window.result_tabs.currentIndex() == 0
    live_before_done = _wait_for_report(window)
    try:
        assert window._last_report is not None
        assert live_before_done, "stdout só apareceu depois do processo terminar"
        assert "fim da execucao" in window.stdout_text.toPlainText()
    finally:
        window.close()
        app.processEvents()
