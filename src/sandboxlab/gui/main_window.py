"""MainWindow: the four screens of spec §15 — Executar, Resultado,
Histórico, Sistema. Imports the core DIRECTLY (never via REST, §4) and runs
every core call in worker threads so the interface never blocks.

Modo leve (§15): disables visual effects and requests `--detail brief`
reports. It NEVER weakens profile semantics — isolation is the core's job.
"""

from __future__ import annotations

import os

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFontDatabase
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QPlainTextEdit,
    QPushButton,
    QSlider,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .worker import RunWorker

_RISK_COLORS = {
    "low": QColor("#2e7d32"),
    "medium": QColor("#ef6c00"),
    "high": QColor("#c62828"),
}
_RISK_PT = {"low": "baixo", "medium": "médio", "high": "alto"}


class ProbeWorker(QObject):
    """Capability probe off the UI thread."""

    probe_ready = Signal(object)

    def __init__(self, refresh: bool = False, parent=None) -> None:
        super().__init__(parent)
        self._refresh = refresh

    def run(self) -> None:
        from ..probe import get_capabilities

        self.probe_ready.emit(get_capabilities(refresh=self._refresh))


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SandboxLab")
        self.resize(920, 640)
        self.light_mode = os.environ.get("SANDBOXLAB_LIGHT") == "1"

        self._run_thread: QThread | None = None
        self._run_thread_before: QThread | None = None  # orphan guard
        self._run_worker: RunWorker | None = None
        self._probe_thread: QThread | None = None
        self._probe_worker: ProbeWorker | None = None
        self._last_report = None

        tabs = QTabWidget()
        tabs.addTab(self._build_run_tab(), "Executar")
        tabs.addTab(self._build_result_tab(), "Resultado")
        tabs.addTab(self._build_history_tab(), "Histórico")
        tabs.addTab(self._build_system_tab(), "Sistema")
        self.setCentralWidget(tabs)
        self.statusBar().showMessage("Pronto")

        self._load_profiles()
        self._fill_settings_table()
        self._start_probe(refresh=False)

    # ------------------------------------------------------------------ #
    # Tab 1: Executar
    # ------------------------------------------------------------------ #
    def _build_run_tab(self) -> QWidget:
        w = QWidget()
        form = QFormLayout(w)
        form.setLabelAlignment(Qt.AlignRight)
        form.setVerticalSpacing(8)

        self.binary_edit = QLineEdit()
        self.binary_edit.setPlaceholderText(
            "ficheiro executável, script, ou pasta de um programa (bundle)"
        )
        pick = QPushButton("Procurar…")
        pick.clicked.connect(self._pick_binary)
        pick_dir = QPushButton("Escolher pasta…")
        pick_dir.clicked.connect(self._pick_bundle)
        row = QHBoxLayout()
        row.addWidget(self.binary_edit, stretch=1)
        row.addWidget(pick)
        row.addWidget(pick_dir)
        form.addRow("Programa:", row)

        self.entrypoint_edit = QLineEdit()
        self.entrypoint_edit.setPlaceholderText(
            "só para pastas: o ficheiro a executar (ex.: run.sh)"
        )
        form.addRow("Ponto de entrada:", self.entrypoint_edit)

        self.args_edit = QLineEdit()
        self.args_edit.setPlaceholderText("argumentos passados ao programa")
        form.addRow("Argumentos:", self.args_edit)

        self.inputs_list = QListWidget()
        self.inputs_list.setMaximumHeight(90)
        add_input = QPushButton("Adicionar…")
        add_input.clicked.connect(self._add_input)
        rm_input = QPushButton("Remover")
        rm_input.clicked.connect(self._remove_input)
        inputs_row = QHBoxLayout()
        inputs_row.addWidget(self.inputs_list, stretch=1)
        inputs_box = QVBoxLayout()
        inputs_box.addLayout(inputs_row)
        btns = QHBoxLayout()
        btns.addWidget(add_input)
        btns.addWidget(rm_input)
        btns.addStretch(1)
        inputs_box.addLayout(btns)
        form.addRow("Ficheiros de entrada:", inputs_box)

        self.profile_combo = QComboBox()
        form.addRow("Perfil:", self.profile_combo)

        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(0, 3600)
        self.timeout_spin.setValue(0)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setToolTip(
            "0 = usar o timeout do perfil. Um valor aqui é sempre respeitado."
        )
        form.addRow("Timeout (0 = do perfil):", self.timeout_spin)

        self.memory_slider = QSlider(Qt.Horizontal)
        self.memory_slider.setRange(0, 4096)  # 0 = adaptativa (§8)
        self.memory_slider.setToolTip(
            "0 = adaptativa (25% da RAM livre). Um jogo pode precisar de "
            "mais: se o relatório disser 'esgotou a memória', sobe isto."
        )
        self.memory_slider.setValue(0)
        self.memory_label = QLabel("0 (adaptativa)")
        self.memory_slider.valueChanged.connect(self._on_memory_changed)
        mem_row = QHBoxLayout()
        mem_row.addWidget(self.memory_slider)
        mem_row.addWidget(self.memory_label)
        form.addRow("Memória (0 = adaptativa):", mem_row)

        self.cpu_slider = QSlider(Qt.Horizontal)
        self.cpu_slider.setRange(10, 100)
        self.cpu_slider.setValue(50)
        self.cpu_label = QLabel()
        self.cpu_slider.valueChanged.connect(lambda v: self.cpu_label.setText(f"{v}%"))
        cpu_row = QHBoxLayout()
        cpu_row.addWidget(self.cpu_slider)
        cpu_row.addWidget(self.cpu_label)
        form.addRow("CPU:", cpu_row)
        self.cpu_slider.setValue(50)
        self.cpu_label.setText("50%")

        self.monitor_check = QCheckBox(
            "Observar syscalls e ficheiros usados (strace, mais lento)"
        )
        self.monitor_check.setToolTip(
            "Mostra que ficheiros o programa abre e que syscalls "
            "perigosas falham (evidência de tentativas de fuga)."
        )
        form.addRow("", self.monitor_check)

        self.audio_check = QCheckBox(
            "Partilhar o dispositivo de som (ENFRAQUECE O ISOLAMENTO)"
        )
        self.audio_check.setToolTip(
            "Sem isto o programa não tem som (erros ALSA). Com isto também "
            "pode abrir o microfone."
        )
        form.addRow("", self.audio_check)

        self.display_check = QCheckBox(
            "Partilhar a sessão gráfica (ENFRAQUECE O ISOLAMENTO)"
        )
        self.display_check.setToolTip(
            "Sem isto, um programa gráfico (um jogo) não abre janela: o "
            "sandbox não tem ecrã. Com isto, o programa vê o teu ecrã."
        )
        form.addRow("", self.display_check)

        self.keep_check = QCheckBox("Manter pasta temporária (--keep)")
        form.addRow("", self.keep_check)
        self.weak_check = QCheckBox("Permitir isolamento fraco (PERIGOSO)")
        form.addRow("", self.weak_check)

        buttons = QHBoxLayout()
        self.run_button = QPushButton("Executar no sandbox")
        self.run_button.setDefault(True)
        self.run_button.clicked.connect(self._start_run)
        self.cancel_button = QPushButton("Cancelar")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel_run)
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch(1)
        form.addRow("", buttons)

        self.run_status = QLabel("")
        self.run_status.setWordWrap(True)
        form.addRow("", self.run_status)
        return w

    # --- pickers ---------------------------------------------------------
    def _pick_bundle(self) -> None:
        """Choose a FOLDER: the whole program is staged read-only."""
        path = QFileDialog.getExistingDirectory(self, "Escolher a pasta do programa")
        if path:
            self.binary_edit.setText(path)
            self.entrypoint_edit.setFocus()

    def _add_input(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Ficheiros de entrada para o programa"
        )
        existing = {
            self.inputs_list.item(i).text() for i in range(self.inputs_list.count())
        }
        for path in paths:
            if path not in existing:
                self.inputs_list.addItem(path)

    def _remove_input(self) -> None:
        for item in self.inputs_list.selectedItems():
            self.inputs_list.takeItem(self.inputs_list.row(item))

    def _load_profiles(self) -> None:
        from ..core.settings import Settings
        from ..profiles.loader import load_profiles

        self.profile_combo.clear()
        try:
            profiles = load_profiles()
            default_profile = Settings.load().default_profile
        except Exception as exc:  # noqa: BLE001 -- UI apresenta o erro sem terminar
            self.run_button.setEnabled(False)
            self.statusBar().showMessage(
                f"Não consegui carregar perfis/definições: {exc}"
            )
            return
        for name in sorted(profiles):
            self.profile_combo.addItem(name)
        selected = default_profile if default_profile in profiles else "strict"
        if selected in profiles:
            self.profile_combo.setCurrentText(selected)
        self.run_button.setEnabled(True)

    def _pick_binary(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Escolher programa")
        if path:
            self.binary_edit.setText(path)

    def _on_memory_changed(self, v: int) -> None:
        self.memory_label.setText(f"{v} MB" if v else "0 (adaptativa)")

    def _adaptive_memory(self, caps) -> int:
        """Slider max = 75% da RAM; default = 25% do disponível (§8)."""
        ceiling = max(256, int((caps.ram_total_mb or 4096) * 0.75))
        default = max(128, int((caps.ram_available_mb or 2048) * 0.25))
        return min(ceiling, default) or 512

    def _start_probe(self, refresh: bool) -> None:
        self._probe_thread = QThread(self)
        self._probe_worker = ProbeWorker(refresh)
        self._probe_worker.moveToThread(self._probe_thread)
        self._probe_thread.started.connect(self._probe_worker.run)
        self._probe_worker.probe_ready.connect(self._on_probe)
        self._probe_worker.probe_ready.connect(self._probe_thread.quit)
        self._probe_thread.start()

    def _on_probe(self, caps) -> None:
        self._caps = caps
        ceiling = max(256, int((caps.ram_total_mb or 4096) * 0.75))
        self.memory_slider.setMaximum(ceiling)
        self.memory_slider.blockSignals(True)
        self.memory_slider.setValue(self._adaptive_memory(caps))
        self.memory_slider.blockSignals(False)
        self.memory_label.setText(f"{self.memory_slider.value()} MB")
        level = caps.isolation_level()
        self.level_label.setText(
            f"Nível de isolamento disponível: "
            f"{level if level is not None else 'nenhum'}"
        )
        self._fill_probe_table(caps)

    def _start_run(self) -> None:
        import shlex
        import threading

        from ..core.models import RunRequest

        binary = self.binary_edit.text().strip()
        if not binary:
            self.run_status.setText("Escolhe um programa primeiro.")
            return
        if self.run_button.isEnabled() is False:
            return  # a run is already in flight

        args_text = self.args_edit.text().strip()
        try:
            args = shlex.split(args_text) if args_text else []
        except ValueError as exc:
            self.run_status.setText(f"Argumentos inválidos: {exc}")
            return
        input_files = [
            self.inputs_list.item(i).text() for i in range(self.inputs_list.count())
        ]

        req_kwargs = {
            "binary": binary,
            "args": args,
            "profile": self.profile_combo.currentText() or None,
            # 0 = "o perfil decide": the request carries None (D37).
            "timeout_s": (self.timeout_spin.value() or None),
            "memory_mb": self.memory_slider.value() or None,  # 0 = adaptativa
            "cpu_percent": self.cpu_slider.value(),
            "keep": self.keep_check.isChecked(),
            "allow_weak_isolation": self.weak_check.isChecked(),
            "input_files": input_files,
            "monitor_syscalls": self.monitor_check.isChecked(),
            "share_display": self.display_check.isChecked(),
            "share_audio": self.audio_check.isChecked(),
        }
        timeout = self.timeout_spin.value()
        if timeout:
            req_kwargs["timeout_s"] = timeout
        entry = self.entrypoint_edit.text().strip()
        if entry:
            req_kwargs["entrypoint"] = entry
        if self.light_mode:
            req_kwargs["detail"] = "brief"
            req_kwargs["light"] = True  # core-level light: no heavy monitors

        self.run_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self._cancel = threading.Event()
        req_kwargs["cancel_event"] = self._cancel
        self._elapsed_s = 0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._on_tick)
        self._timer.start(500)
        self.run_status.setText("A executar no sandbox…")

        # D40: the run id is known in advance, so the output can be
        # followed WHILE the program runs.
        import uuid

        self._run_id = uuid.uuid4().hex[:12]
        self._log_offsets = {"stdout": 0, "stderr": 0}
        self.stdout_text.clear()
        self.stderr_text.clear()
        self._log_timer = QTimer(self)
        self._log_timer.timeout.connect(self._follow_log)
        self._log_timer.start(400)

        self._run_thread = QThread(self)
        # A previous thread must never be orphaned (double-click, or a new
        # run after a cancelled one): stop it deterministically first.
        previous = getattr(self, "_run_thread_before", None)
        if (
            previous is not None
            and previous is not self._run_thread
            and previous.isRunning()
        ):
            previous.quit()
            previous.wait(3000)
        self._run_thread_before = self._run_thread
        self._run_worker = RunWorker(RunRequest(**req_kwargs), run_id=self._run_id)
        self._run_worker.moveToThread(self._run_thread)
        self._run_thread.started.connect(self._run_worker.run)
        self._run_worker.finished_report.connect(self._on_report)
        self._run_worker.failed.connect(self._on_run_failed)
        self._run_worker.finished_report.connect(self._run_thread.quit)
        self._run_worker.failed.connect(self._run_thread.quit)
        self._run_thread.start()

    def _on_run_failed(self, message: str, exit_code: int) -> None:
        self._stop_timer()
        self.run_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        self.run_status.setText(f"Erro (exit {exit_code}): {message}")

    def _stop_timer(self) -> None:
        timer = getattr(self, "_timer", None)
        if timer is not None:
            timer.stop()
        log_timer = getattr(self, "_log_timer", None)
        if log_timer is not None:
            log_timer.stop()
        try:
            self._follow_log()  # the last lines
        except OSError:
            # read-only/absent data dir: nothing to follow — never crash
            pass

    def _on_tick(self) -> None:
        """The clock of the running job: the UI never looks frozen."""
        self._elapsed_s = getattr(self, "_elapsed_s", 0) + 0.5
        if self.run_button.isEnabled():
            return
        chosen = self.timeout_spin.value()
        limit = f"{chosen} s" if chosen else "do perfil"
        self.run_status.setText(
            f"A executar no sandbox… {self._elapsed_s:.0f} s (timeout {limit})"
        )

    def _follow_log(self) -> None:
        """Show the output as it is produced (D40)."""
        from ..core.runlog import stderr_path, stdout_path, tail

        run_id = getattr(self, "_run_id", None)
        if not run_id:
            return
        offsets = getattr(self, "_log_offsets", {"stdout": 0, "stderr": 0})
        text, offsets["stdout"] = tail(stdout_path(run_id), offsets["stdout"])
        if text:
            self.stdout_text.appendPlainText(text.rstrip("\n"))
            self.stdout_text.moveCursor(self.stdout_text.textCursor().End)
        text, offsets["stderr"] = tail(stderr_path(run_id), offsets["stderr"])
        if text:
            self.stderr_text.appendPlainText(text.rstrip("\n"))
            self.stderr_text.moveCursor(self.stderr_text.textCursor().End)
        self._log_offsets = offsets

    def _cancel_run(self) -> None:
        """Ask the core to stop the running program (§15: the UI never blocks)."""
        cancel = getattr(self, "_cancel", None)
        if cancel is not None:
            cancel.set()
            self.run_status.setText("A cancelar…")
            self.cancel_button.setEnabled(False)

    def _on_report(self, report) -> None:
        self._stop_timer()
        self.run_button.setEnabled(True)
        self.cancel_button.setEnabled(False)
        cancelled = any("cancelada" in w for w in report.warnings)
        if cancelled:
            verb = "cancelada"
        elif report.result.timed_out:
            verb = "terminada por timeout"
        else:
            verb = "concluída"
        self.run_status.setText(
            f"Execução {report.run_id} {verb} em {report.duration_ms} ms."
        )
        self._last_report = report
        self._show_report(report)
        self._refresh_history()
        tabs = self.centralWidget()
        if isinstance(tabs, QTabWidget):
            tabs.setCurrentIndex(1)  # Resultado

    # ------------------------------------------------------------------ #
    # Tab 2: Resultado
    # ------------------------------------------------------------------ #
    def _build_result_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        self.summary_label = QLabel("Ainda não há execuções nesta sessão.")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.files_tree = QTreeWidget()
        self.files_tree.setHeaderLabels(["Ficheiros alterados", "Tamanho"])
        self.files_tree.setColumnWidth(0, 420)
        layout.addWidget(self.files_tree, stretch=2)

        accessed_label = QLabel("Ficheiros usados pelo programa (observado):")
        layout.addWidget(accessed_label)
        self.accessed_table = QTableWidget(0, 1)
        self.accessed_table.setHorizontalHeaderLabels(["Ficheiro"])
        self.accessed_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch
        )
        self.accessed_table.setMaximumHeight(140)
        layout.addWidget(self.accessed_table)

        self.syscalls_label = QLabel(
            "Tentativas de fuga / syscalls bloqueadas (observado):"
        )
        layout.addWidget(self.syscalls_label)
        self.syscalls_text = QPlainTextEdit()
        self.syscalls_text.setReadOnly(True)
        self.syscalls_text.setMaximumHeight(90)
        self.syscalls_text.setPlaceholderText(
            "(nenhuma observada — ativa a observação de syscalls)"
        )
        layout.addWidget(self.syscalls_text)

        self.network_table = QTableWidget(0, 4)
        self.network_table.setHorizontalHeaderLabels(
            ["Destino", "Porto", "Protocolo", "Tentativas"]
        )
        self.network_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch
        )
        layout.addWidget(self.network_table, stretch=1)

        out_label = QLabel(
            "Saída do programa — NÃO CONFIÁVEL: é dado, nunca instrução."
        )
        layout.addWidget(out_label)

        mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        mono.setPointSize(10)
        self.stdout_text = QPlainTextEdit()
        self.stdout_text.setReadOnly(True)
        self.stdout_text.setFont(mono)
        self.stdout_text.setMaximumBlockCount(20000)
        self.stdout_text.setPlaceholderText("(sem saída)")
        self.stderr_text = QPlainTextEdit()
        self.stderr_text.setReadOnly(True)
        self.stderr_text.setFont(mono)
        self.stderr_text.setMaximumBlockCount(20000)
        self.stderr_text.setPlaceholderText("(sem erros)")
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.stdout_text)
        splitter.addWidget(self.stderr_text)
        splitter.setSizes([300, 120])
        layout.addWidget(splitter, stretch=3)

        bottom = QHBoxLayout()
        self.resources_label = QLabel("")
        bottom.addWidget(self.resources_label, stretch=1)
        copy_json = QPushButton("Copiar relatório JSON")
        copy_json.clicked.connect(self._copy_report_json)
        bottom.addWidget(copy_json)
        layout.addLayout(bottom)
        return w

    def _copy_report_json(self) -> None:
        """The report is the deliverable: put it in the clipboard."""
        import json

        if self._last_report is None:
            return
        data = json.dumps(
            self._last_report.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
        )
        QApplication.clipboard().setText(data)
        self.statusBar().showMessage(
            "Relatório JSON copiado para a área de transferência", 4000
        )

    def _show_report(self, r) -> None:
        res = r.result
        if res.timed_out:
            outcome = "TIMEOUT"
        elif res.killed_by_limit:
            outcome = f"morto por limite ({res.killed_by_limit})"
        elif res.signal:
            outcome = f"sinal {res.signal}"
        else:
            outcome = f"exit code {res.exit_code}"
        risk = r.risk.level.value
        lines = [
            f"Execução {r.run_id} — {r.duration_ms} ms — resultado: {outcome}",
            (
                f"Isolamento: nível {r.isolation.level} ({r.isolation.backend}) — "
                f"risco heurístico: {_RISK_PT.get(risk, risk)}"
            ),
        ]
        self._set_summary(lines[0], lines[1], _RISK_COLORS.get(risk, QColor("#424242")))
        for reason in r.risk.reasons:
            self.summary_label.setText(self.summary_label.text() + f"\n  • {reason}")
        for warning in r.warnings:
            self.summary_label.setText(self.summary_label.text() + f"\n  ⚠ {warning}")
        if r.monitors_unavailable:
            self.summary_label.setText(
                self.summary_label.text()
                + "\n  Monitores indisponíveis: "
                + "; ".join(r.monitors_unavailable)
            )

        self.files_tree.clear()
        groups = (
            ("Criados", r.files.created),
            ("Modificados", r.files.modified),
        )
        for title, entries in groups:
            if not entries:
                continue
            top = QTreeWidgetItem([title, ""])
            self.files_tree.addTopLevelItem(top)
            for f in entries:
                item = QTreeWidgetItem([f.path, f"{f.size_bytes / 1024:.1f} KB"])
                item.setToolTip(0, f"sha256: {f.sha256}")
                top.addChild(item)
        if r.files.deleted:
            top = QTreeWidgetItem(["Apagados", ""])
            self.files_tree.addTopLevelItem(top)
            for path in r.files.deleted:
                top.addChild(QTreeWidgetItem([path, ""]))
        if r.files.truncated:
            self.files_tree.addTopLevelItem(QTreeWidgetItem(["… lista truncada", ""]))
        self.files_tree.expandAll()

        self.accessed_table.setRowCount(0)
        for path in r.files_accessed[:400]:
            row = self.accessed_table.rowCount()
            self.accessed_table.insertRow(row)
            self.accessed_table.setItem(row, 0, QTableWidgetItem(path))
        if r.files_accessed_truncated:
            self.accessed_table.insertRow(self.accessed_table.rowCount())
            self.accessed_table.setItem(
                self.accessed_table.rowCount() - 1,
                0,
                QTableWidgetItem("… lista truncada"),
            )
        if not r.files_accessed:
            self.accessed_table.insertRow(0)
            self.accessed_table.setItem(
                0,
                0,
                QTableWidgetItem(
                    "(sem dados — ativa 'Observar syscalls e ficheiros usados')"
                ),
            )
        parts: list[str] = []
        if r.syscalls_blocked:
            parts.append("BLOQUEADAS (tentativas que falharam):")
            parts += [f"  • {x}" for x in r.syscalls_blocked]
        if r.syscalls_executed:
            parts.append("EXECUTADAS (syscalls perigosas que passaram):")
            parts += [f"  • {x}" for x in r.syscalls_executed]
        self.syscalls_text.setPlainText("\n".join(parts))

        self.network_table.setRowCount(0)
        for a in r.network.attempts:
            row = self.network_table.rowCount()
            self.network_table.insertRow(row)
            for col, value in enumerate(
                [a.destination, str(a.port or ""), a.protocol, str(a.count)]
            ):
                self.network_table.setItem(row, col, QTableWidgetItem(value))

        self.resources_label.setText(
            f"Recursos — pico {r.resources.peak_memory_mb:.0f} MB · "
            f"CPU {r.resources.cpu_time_ms} ms · "
            f"{r.resources.processes} processo(s) · "
            f"syscalls bloqueadas: {len(r.syscalls_blocked)}"
        )
        self.stdout_text.setPlainText(r.output.stdout)
        self.stderr_text.setPlainText(r.output.stderr)
        if r.output.truncated:
            self.stderr_text.appendPlainText("\n[saída truncada pelo limite do perfil]")

    def _set_summary(self, line1: str, line2: str, color: QColor) -> None:
        self.summary_label.setText(f"{line1}\n{line2}")
        self.summary_label.setStyleSheet(f"color: {color.name()};")

    # ------------------------------------------------------------------ #
    # Tab 3: Histórico
    # ------------------------------------------------------------------ #
    def _build_history_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        buttons = QHBoxLayout()
        refresh = QPushButton("Atualizar")
        refresh.clicked.connect(self._refresh_history)
        open_btn = QPushButton("Abrir relatório selecionado")
        open_btn.clicked.connect(self._open_selected_run)
        buttons.addWidget(refresh)
        buttons.addWidget(open_btn)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.history_table = QTableWidget(0, 6)
        self.history_table.setHorizontalHeaderLabels(
            ["run_id", "Data", "Programa", "Perfil", "Exit", "Risco"]
        )
        self.history_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.Stretch
        )
        self.history_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.history_table)
        return w

    def _refresh_history(self) -> None:
        from ..report.store import list_runs

        runs = list_runs(100)
        self.history_table.setRowCount(0)
        for run in runs:
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)
            values = [
                run.get("run_id", ""),
                (run.get("started_at", "") or "")[:19].replace("T", " "),
                run.get("binary", ""),
                run.get("profile", ""),
                str(run.get("exit_code")),
                run.get("risk", "?"),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 5 and value in _RISK_COLORS:
                    item.setForeground(_RISK_COLORS[value])
                self.history_table.setItem(row, col, item)

    def _open_selected_run(self) -> None:
        from ..report.store import load_report

        row = self.history_table.currentRow()
        if row < 0:
            return
        run_id = self.history_table.item(row, 0).text()
        try:
            report = load_report(run_id)
        except Exception as exc:  # noqa: BLE001 -- UI apresenta o erro sem terminar
            self.run_status.setText(f"Erro ao abrir {run_id}: {exc}")
            return
        self._last_report = report
        self._show_report(report)
        tabs = self.centralWidget()
        if isinstance(tabs, QTabWidget):
            tabs.setCurrentIndex(1)

    # ------------------------------------------------------------------ #
    # Tab 4: Sistema
    # ------------------------------------------------------------------ #
    def _build_system_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        self.level_label = QLabel("A sondar capacidades…")
        layout.addWidget(self.level_label)

        self.probe_table = QTableWidget(0, 2)
        self.probe_table.setHorizontalHeaderLabels(["Capacidade", "Valor"])
        self.probe_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.probe_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.probe_table, stretch=2)

        refresh = QPushButton("Re-sondar (ignora a cache)")
        refresh.clicked.connect(lambda: self._start_probe(refresh=True))
        layout.addWidget(refresh)

        self.light_check = QCheckBox(
            "Modo leve (sem efeitos visuais; relatórios 'brief')"
        )
        self.light_check.setChecked(self.light_mode)
        self.light_check.toggled.connect(self._toggle_light)
        layout.addWidget(self.light_check)

        # --- definições (o utilizador ou um agente de IA podem mudar) ---
        settings_label = QLabel("Definições (limites, perfil, cache):")
        settings_label.setStyleSheet("font-weight: bold;")
        layout.addWidget(settings_label)

        self.settings_table = QTableWidget(0, 2)
        self.settings_table.setHorizontalHeaderLabels(["Definição", "Valor"])
        self.settings_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch
        )
        self.settings_table.setEditTriggers(
            QTableWidget.EditTrigger.DoubleClicked
            | QTableWidget.EditTrigger.EditKeyPressed
        )
        self.settings_table.setMaximumHeight(260)
        layout.addWidget(self.settings_table)

        settings_buttons = QHBoxLayout()
        save_settings = QPushButton("Guardar definições")
        save_settings.clicked.connect(self._save_settings)
        reset_settings = QPushButton("Repor predefinições")
        reset_settings.clicked.connect(self._reset_settings)
        settings_buttons.addWidget(save_settings)
        settings_buttons.addWidget(reset_settings)
        settings_buttons.addStretch(1)
        layout.addLayout(settings_buttons)

        note = QLabel(
            "Nota honesta: o SandboxLab não protege contra exploits de "
            "kernel nem faz análise de malware avançado — para isso usa o "
            "perfil vm-paranoico (microVM). O relatório nunca declara um "
            "programa 'seguro'."
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        return w

    def _toggle_light(self, checked: bool) -> None:
        self.light_mode = checked

    # --- settings --------------------------------------------------------
    def _fill_settings_table(self) -> None:
        """Show the effective settings (the user can edit them)."""
        from ..core.settings import Settings, SettingsError, settings_help

        try:
            current = Settings.load()
        except SettingsError as exc:
            self.settings_table.setRowCount(0)
            self.statusBar().showMessage(f"Definição inválida: {exc}")
            return
        self.settings_table.setRowCount(0)
        for key, description, default in settings_help():
            row = self.settings_table.rowCount()
            self.settings_table.insertRow(row)
            name_item = QTableWidgetItem(key)
            name_item.setToolTip(description)
            self.settings_table.setItem(row, 0, name_item)
            value = getattr(current, key, default)
            self.settings_table.setItem(row, 1, QTableWidgetItem(str(value)))

    def _save_settings(self) -> None:
        from ..core.settings import Settings, SettingsError

        values: dict[str, object] = {}
        for row in range(self.settings_table.rowCount()):
            key_item = self.settings_table.item(row, 0)
            value_item = self.settings_table.item(row, 1)
            if key_item is None or value_item is None:
                continue
            values[key_item.text()] = value_item.text()
        try:
            current = Settings.load().with_changes(values)
            current.save()
        except SettingsError as exc:
            self.statusBar().showMessage(f"Definição inválida: {exc}", 6000)
            return
        self._fill_settings_table()
        self.statusBar().showMessage(f"Definições guardadas em {Settings.path()}", 5000)

    def _reset_settings(self) -> None:
        from ..core.settings import Settings

        Settings.defaults().save()
        self._fill_settings_table()
        self._load_profiles()
        self.statusBar().showMessage("Definições repostas", 4000)

    def _fill_probe_table(self, caps) -> None:
        data = caps.model_dump()
        self.probe_table.setRowCount(0)
        for key, value in data.items():
            row = self.probe_table.rowCount()
            self.probe_table.insertRow(row)
            mark = {True: "sim", False: "não"}.get(value, str(value))
            self.probe_table.setItem(row, 0, QTableWidgetItem(key))
            self.probe_table.setItem(row, 1, QTableWidgetItem(mark))

    # ------------------------------------------------------------------ #
    def closeEvent(self, event) -> None:
        """Stop workers deterministically before closing.

        `quit()` only stops a thread's event loop — the call itself is
        DELIVERED by the event loop. Without processing events, queued
        quit()s never run (off-screen tests, headless runs), so we:
        1. process events to deliver pending signals/quits,
        2. quit + wait each thread with a bounded deadline,
        3. report (never silently) what refused to stop.
        """
        deadline_ms = 10_000
        for thread in (self._run_thread, self._probe_thread):
            if thread is None:
                continue
            if thread.isRunning():
                QApplication.processEvents()
                thread.quit()
                if not thread.wait(deadline_ms):
                    print(
                        "SandboxLab: aviso — uma thread auxiliar não parou "
                        "a tempo; o relatório da execução pode ficar "
                        "incompleto.",
                        flush=True,
                    )
        super().closeEvent(event)
