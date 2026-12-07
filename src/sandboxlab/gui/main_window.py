"""MainWindow: the four screens of spec §15 — Executar, Resultado,
Histórico, Sistema. Imports the core DIRECTLY (never via REST, §4) and runs
every core call in worker threads so the interface never blocks.

Modo leve (§15): disables visual effects and requests `--detail brief`
reports. It NEVER weakens profile semantics — isolation is the core's job.
"""

from __future__ import annotations

import os

from PySide6.QtCore import QObject, QSettings, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QFontDatabase, QTextCursor
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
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


class HistoryWorker(QObject):
    """Carrega o histórico fora da thread da interface."""

    loaded = Signal(object)

    def run(self) -> None:
        from ..report.store import list_runs

        self.loaded.emit(list_runs(200))


class ComparisonWorker(QObject):
    """Compara duas execuções fora da thread da interface."""

    compared = Signal(object)
    failed = Signal(str)

    def __init__(self, left: str, right: str, parent=None) -> None:
        super().__init__(parent)
        self._left = left
        self._right = right

    def run(self) -> None:
        from ..core.analysis import compare_reports
        from ..report.store import load_report

        try:
            result = compare_reports(load_report(self._left), load_report(self._right))
        except Exception as exc:  # noqa: BLE001 -- convertido em erro da UI
            self.failed.emit(str(exc))
            return
        self.compared.emit(result)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SandboxLab")
        self.resize(920, 640)
        self.setAcceptDrops(True)  # arrastar um programa para a janela
        self.light_mode = os.environ.get("SANDBOXLAB_LIGHT") == "1"

        self._run_thread: QThread | None = None
        self._run_thread_before: QThread | None = None  # orphan guard
        self._run_worker: RunWorker | None = None
        self._probe_thread: QThread | None = None
        self._probe_worker: ProbeWorker | None = None
        self._history_thread: QThread | None = None
        self._history_worker: HistoryWorker | None = None
        self._compare_thread: QThread | None = None
        self._compare_worker: ComparisonWorker | None = None
        self._last_report = None

        tabs = QTabWidget()
        tabs.addTab(self._build_run_tab(), "Executar")
        tabs.addTab(self._build_result_tab(), "Resultado")
        tabs.addTab(self._build_history_tab(), "Histórico")
        tabs.addTab(self._build_system_tab(), "Sistema")
        self.setCentralWidget(tabs)
        self.statusBar().showMessage("Pronto")
        self._build_menu()

        self._load_profiles()
        self._restore_form_state()
        self._fill_settings_table()
        self._apply_theme()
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
            "executável .exe/.bat ou script"
            if os.name == "nt"
            else "executável Linux, script ou bundle — ex.: /bin/ls, /usr/bin/python3"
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
        self.profile_combo.currentTextChanged.connect(self._on_profile_changed)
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

        self.danger_banner = QLabel("")
        self.danger_banner.setWordWrap(True)
        self.danger_banner.setVisible(False)
        form.addRow("", self.danger_banner)
        for check in (self.audio_check, self.display_check, self.weak_check):
            check.toggled.connect(self._update_danger_banner)

        # Paridade com a CLI: opções avançadas escondidas por omissão para
        # não sobrecarregar o formulário principal.
        self._advanced_group = QGroupBox("Opções avançadas (como na CLI)")
        self._advanced_group.setCheckable(True)
        self._advanced_group.setChecked(False)
        adv = QFormLayout(self._advanced_group)
        self.network_combo = QComboBox()
        self.network_combo.addItems(
            ["(do perfil)", "none", "loopback", "proxy-log", "allow"]
        )
        adv.addRow("Rede:", self.network_combo)
        self.processes_spin = QSpinBox()
        self.processes_spin.setRange(0, 4096)
        self.processes_spin.setToolTip("0 = usar o valor do perfil.")
        adv.addRow("Máx. processos:", self.processes_spin)
        self.interpreter_edit = QLineEdit()
        self.interpreter_edit.setPlaceholderText("ex.: /usr/bin/python3")
        adv.addRow("Interpretador:", self.interpreter_edit)
        self.writable_edit = QLineEdit()
        self.writable_edit.setPlaceholderText(
            "caminhos do host graváveis, separados por ; (perfil build)"
        )
        adv.addRow("Pastas graváveis:", self.writable_edit)
        self.fields_edit = QLineEdit()
        self.fields_edit.setPlaceholderText("ex.: result,files,syscalls_blocked")
        adv.addRow("Campos do relatório:", self.fields_edit)
        self.warm_check = QCheckBox("Reutilizar VM pré-iniciada (warm-pool)")
        adv.addRow("", self.warm_check)
        self.detail_combo = QComboBox()
        self.detail_combo.addItems(["normal", "brief", "full"])
        adv.addRow("Detalhe do relatório:", self.detail_combo)
        form.addRow(self._advanced_group)
        self._advanced_group.toggled.connect(self._set_advanced_options_visible)
        self._set_advanced_options_visible(self._advanced_group.isChecked())

        buttons = QHBoxLayout()
        self.run_button = QPushButton("Executar no sandbox")
        self.run_button.setDefault(True)
        self.run_button.clicked.connect(self._start_run)
        self.cancel_button = QPushButton("Cancelar")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel_run)
        self.analyze_button = QPushButton("Analisar (1 clique)")
        self.analyze_button.setToolTip(
            "Análise estática primeiro (sem executar) e, se o formato "
            "correr nesta máquina, execução isolada com observação ligada."
        )
        self.analyze_button.clicked.connect(self._analyze_and_run)
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.analyze_button)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch(1)
        form.addRow("", buttons)

        self.run_status = QLabel("")
        self.run_status.setTextFormat(Qt.PlainText)
        self.run_status.setWordWrap(True)
        form.addRow("", self.run_status)
        return w

    # --- pickers ---------------------------------------------------------
    def _pick_bundle(self) -> None:
        """Choose a FOLDER: the whole program is staged read-only."""
        path = QFileDialog.getExistingDirectory(self, "Escolher a pasta do programa")
        if path:
            self.binary_edit.setText(path)
            self._hint_for_path(path)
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
            self.profile_combo.setItemData(
                self.profile_combo.count() - 1,
                profiles[name].description,
                Qt.ToolTipRole,
            )
        selected = default_profile if default_profile in profiles else "strict"
        if selected in profiles:
            self.profile_combo.setCurrentText(selected)
        self._on_profile_changed(self.profile_combo.currentText())
        self.run_button.setEnabled(True)

    def _pick_binary(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Escolher executável ou script",
            "",
            (
                "Programas Windows (*.exe *.bat *.cmd);;Todos os ficheiros (*)"
                if os.name == "nt"
                else "Programas e scripts (*);;Todos os ficheiros (*)"
            ),
        )
        if path:
            from pathlib import Path

            selected = Path(path)
            if selected.is_symlink():
                try:
                    resolved = selected.resolve(strict=True)
                except OSError as exc:
                    self.statusBar().showMessage(
                        f"Não consegui resolver o symlink: {exc}", 6000
                    )
                else:
                    self.binary_edit.setText(str(resolved))
                    self._hint_for_path(str(resolved))
                    self.statusBar().showMessage(
                        f"Symlink resolvido para o ficheiro real: {resolved}", 6000
                    )
                    return
            self.binary_edit.setText(path)
            self._hint_for_path(path)

    # --- análise estática / arrastar-e-largar ---------------------------
    @staticmethod
    def _paths_from_mime(mime) -> list[str]:
        paths: list[str] = []
        for url in mime.urls():
            if url.isLocalFile():
                paths.append(url.toLocalFile())
        return paths

    def dragEnterEvent(self, event) -> None:
        if self._paths_from_mime(event.mimeData()):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:
        paths = self._paths_from_mime(event.mimeData())
        if not paths:
            event.ignore()
            return
        self.binary_edit.setText(paths[0])
        self._hint_for_path(paths[0])
        event.acceptProposedAction()

    def _hint_for_path(self, path: str) -> None:
        """Orientação imediata conforme o tipo de ficheiro escolhido."""
        from pathlib import Path

        target = Path(path)
        if target.is_dir():
            self.run_status.setText(
                "Pasta (bundle): indica o ponto de entrada dentro da pasta."
            )
            return
        if not target.is_file():
            return
        from ..core.static_analysis import detect_kind

        kind = detect_kind(target)
        if kind in ("pe", "batch"):
            self.run_status.setText(
                "Ficheiro Windows (.exe/.bat): usa «Analisar (1 clique)» "
                "para análise estática sem executar. Em Linux o SandboxLab "
                "não executa este formato; num host Windows usa o perfil "
                "'windows-sandbox'."
            )
        elif kind == "powershell":
            self.run_status.setText(
                "Script PowerShell: usa «Analisar (1 clique)» — a análise "
                "estática mostra os padrões antes de qualquer execução."
            )

    def _static_for_current_binary(self) -> dict | None:
        from pathlib import Path

        target = Path(self.binary_edit.text().strip())
        if target.is_dir():
            entry = self.entrypoint_edit.text().strip()
            if not entry:
                return None
            target = target / entry
        if not target.is_file():
            return None
        from ..core.static_analysis import analyze_file

        try:
            return analyze_file(target)
        except OSError:
            return None

    @staticmethod
    def _format_static(data: dict) -> str:
        lines = [
            f"Tipo: {data.get('kind', '?')}",
            f"Tamanho: {data.get('size_bytes', '?')} bytes",
            f"SHA-256: {data.get('sha256', '')}",
        ]
        if data.get("truncated"):
            lines.append("(leitura truncada aos primeiros 32 MB para a análise)")
        if data.get("machine") or data.get("sections"):
            if data.get("is_dll"):
                lines.append("É uma DLL (não um executável autónomo).")
            lines.append("Secções:")
            for sect in data.get("sections", [])[:20]:
                lines.append(
                    f"  • {sect.get('name', '?')}: {sect.get('raw_size', 0)} bytes, "
                    f"entropia {sect.get('entropy', '?')}"
                )
            if data.get("export_count"):
                lines.append(f"Funções exportadas: {data['export_count']}")
            if data.get("imported_dlls"):
                lines.append(
                    "DLLs importadas: " + ", ".join(data["imported_dlls"][:20])
                )
        if data.get("suspicious_imports"):
            lines.append("Imports sensíveis:")
            for entry in data["suspicious_imports"][:20]:
                lines.append(
                    f"  • {entry['function']} ({entry['dll']}) [{entry['category']}]"
                )
        if data.get("indicators"):
            lines.append("Indicadores:")
            for indicator in data["indicators"][:30]:
                where = f"linha {indicator['line']}" if indicator.get("line") else "—"
                lines.append(
                    f"  • [{indicator['category']}] {indicator['label']} ({where})"
                )
        if data.get("urls"):
            lines.append("URLs embutidas: " + ", ".join(data["urls"][:10]))
        if data.get("ips"):
            lines.append("IPs embutidos: " + ", ".join(data["ips"][:10]))
        if data.get("interesting_strings"):
            lines.append("Strings de interesse (amostra):")
            lines += [f"  • {s}" for s in data["interesting_strings"][:20]]
        lines.append("")
        lines.append(
            "Isto é evidência estática, não um veredicto: a ausência de "
            "indicadores não prova que o programa é seguro."
        )
        return "\n".join(lines)

    def _show_static_analysis(self, data: dict | None) -> None:
        if data is None:
            return
        self.static_text.setPlainText(self._format_static(data))
        tabs = self.centralWidget()
        if isinstance(tabs, QTabWidget):
            tabs.setCurrentIndex(1)
        if hasattr(self, "diagnostic_tabs") and hasattr(self, "_static_page"):
            self.result_tabs.setCurrentWidget(self._diagnostic_page)
            self.diagnostic_tabs.setCurrentWidget(self._static_page)

    def _analyze_and_run(self) -> None:
        """1 clique: estática primeiro; executa só se o formato correr aqui."""
        import sys

        binary = self.binary_edit.text().strip()
        if not binary:
            self.run_status.setText("Escolhe um programa primeiro.")
            return
        data = self._static_for_current_binary()
        if data is not None:
            self._show_static_analysis(data)
        kind = (data or {}).get("kind", "")
        on_linux = sys.platform.startswith("linux")
        if kind in ("pe", "batch") and on_linux:
            self.run_status.setText(
                "Analisado sem executar: é um programa Windows e este host "
                "é Linux (sem Wine, por design). Vê Diagnóstico → Estática."
            )
            self.statusBar().showMessage(
                "Análise estática concluída; execução recusada neste formato/host.",
                8000,
            )
            return
        if (
            kind in ("pe", "batch")
            and not self.profile_combo.findText("windows-sandbox") < 0
        ):
            self.profile_combo.setCurrentText("windows-sandbox")
        previous_monitor = self.monitor_check.isChecked()
        self.monitor_check.setChecked(True)  # analisar = observar tudo
        try:
            self._start_run()
        finally:
            self.monitor_check.setChecked(previous_monitor)

    def _on_profile_changed(self, name: str) -> None:
        unsupported = name == "windows-sandbox"
        self.cpu_slider.setEnabled(not unsupported)
        self.cpu_slider.setToolTip(
            "Windows Sandbox não aplica cpu_percent neste backend."
            if unsupported
            else "Percentagem máxima de CPU para o programa."
        )

    def _on_memory_changed(self, v: int) -> None:
        self.memory_label.setText(f"{v} MB" if v else "0 (adaptativa)")

    def _set_advanced_options_visible(self, visible: bool) -> None:
        """Recolher realmente as opções avançadas, não apenas desativá-las."""
        children = self._advanced_group.findChildren(
            QWidget, options=Qt.FindDirectChildrenOnly
        )
        for child in children:
            child.setVisible(visible)

    def _update_danger_banner(self, _checked: bool = False) -> None:
        """Aviso persistente (não modal) quando o isolamento é enfraquecido."""
        active = [
            label
            for label, check in (
                ("sessão gráfica partilhada", self.display_check),
                ("dispositivo de som partilhado", self.audio_check),
                ("isolamento fraco permitido", self.weak_check),
            )
            if check.isChecked()
        ]
        if active:
            self.danger_banner.setText(
                "⚠ ENFRAQUECE O ISOLAMENTO: " + ", ".join(active) + "."
            )
            self.danger_banner.setStyleSheet(
                "color: #c62828; font-weight: bold; border: 1px solid #c62828; "
                "border-radius: 4px; padding: 4px;"
            )
            self.danger_banner.setVisible(True)
        else:
            self.danger_banner.clear()
            self.danger_banner.setStyleSheet("")
            self.danger_banner.setVisible(False)

    def _adaptive_memory(self, caps) -> int:
        """Slider max = 75% da RAM; default = 25% do disponível (§8)."""
        ceiling = max(256, int((caps.ram_total_mb or 4096) * 0.75))
        default = max(128, int((caps.ram_available_mb or 2048) * 0.25))
        return min(ceiling, default) or 512

    def _start_probe(self, refresh: bool) -> None:
        # «Re-sondar» não pode deixar threads órfãs (mesma guarda do run).
        previous = getattr(self, "_probe_thread", None)
        if previous is not None and previous.isRunning():
            QApplication.processEvents()
            previous.quit()
            previous.wait(3000)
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

    def _show_result_output(self) -> None:
        if hasattr(self, "result_tabs"):
            self.result_tabs.setCurrentIndex(0)
        tabs = self.centralWidget()
        if isinstance(tabs, QTabWidget):
            tabs.setCurrentIndex(1)

    def _prepare_result_for_run(
        self, run_id: str, binary: str, profile: str | None
    ) -> None:
        """Trocar para Resultado já durante o arranque, sem dados da run anterior."""
        self._last_report = None
        self._running_binary = binary
        self._running_profile = profile or "predefinido"
        self._set_report_actions_enabled(False)
        self.summary_label.setText(f"Execução {run_id} em curso…\nPrograma: {binary}")
        self.context_label.setText(
            f"Perfil: {self._running_profile} · stdout/stderr ao vivo. "
            "Os diagnósticos completos aparecem no fim."
        )
        self.resources_label.setText("A aguardar o fim da execução…")
        self.stdout_text.clear()
        self.stderr_text.clear()
        self.files_tree.clear()
        self.accessed_table.setRowCount(0)
        self.trace_table.setRowCount(0)
        self.network_table.setRowCount(0)
        self.syscalls_text.clear()
        self.replay_text.clear()
        self.comparison_text.clear()
        self.comparison_summary.setText(
            "Selecione duas execuções no Histórico e clique Comparar."
        )
        self._show_result_output()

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

        profile_name = self.profile_combo.currentText() or None
        if profile_name == "windows-sandbox":
            unsupported = []
            if self.monitor_check.isChecked():
                unsupported.append("monitor_syscalls")
            if self.display_check.isChecked():
                unsupported.append("share_display")
            if self.audio_check.isChecked():
                unsupported.append("share_audio")
            if self.light_mode:
                unsupported.append("light")
            if self._advanced_group.isChecked():
                if self.processes_spin.value():
                    unsupported.append("max_processes")
                if self.writable_edit.text().strip():
                    unsupported.append("fs_writable_paths")
                if self.warm_check.isChecked():
                    unsupported.append("warm_pool")
            if unsupported:
                self.run_status.setText(
                    "Windows Sandbox não suporta: " + ", ".join(unsupported)
                )
                return

        req_kwargs = {
            "binary": binary,
            "args": args,
            "profile": profile_name,
            # 0 = "o perfil decide": the request carries None (D37).
            "timeout_s": (self.timeout_spin.value() or None),
            "memory_mb": self.memory_slider.value() or None,  # 0 = adaptativa
            # O Windows Sandbox não implementa CPU/process quotas. O motor
            # rejeita valores explícitos; não enviar o default visual de 50%.
            "cpu_percent": (
                None if profile_name == "windows-sandbox" else self.cpu_slider.value()
            ),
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
        if self._advanced_group.isChecked():
            network = self.network_combo.currentText()
            if network != "(do perfil)":
                req_kwargs["network"] = network
            processes = self.processes_spin.value()
            if processes:
                req_kwargs["max_processes"] = processes
            interpreter = self.interpreter_edit.text().strip()
            if interpreter:
                req_kwargs["interpreter"] = interpreter
            writable = [
                p.strip() for p in self.writable_edit.text().split(";") if p.strip()
            ]
            if writable:
                req_kwargs["fs_writable_paths"] = writable
            fields = [
                f.strip() for f in self.fields_edit.text().split(",") if f.strip()
            ]
            if fields:
                req_kwargs["fields"] = fields
            req_kwargs["warm_pool"] = self.warm_check.isChecked()
            req_kwargs["detail"] = self.detail_combo.currentText()
        if self.light_mode:
            req_kwargs["detail"] = "brief"
            req_kwargs["light"] = True  # core-level light: no heavy monitors

        try:
            request = RunRequest(**req_kwargs)
        except (TypeError, ValueError) as exc:
            self.run_status.setText(f"Pedido inválido: {exc}")
            return

        # Permite «repetir última execução» sem reconstruir o pedido.
        self._last_request_kwargs = {
            k: v for k, v in req_kwargs.items() if k != "cancel_event"
        }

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
        self._prepare_result_for_run(self._run_id, binary, req_kwargs.get("profile"))
        self._log_offsets = {"stdout": 0, "stderr": 0}
        self._log_partial = {"stdout": b"", "stderr": b""}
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
        self._run_worker = RunWorker(request, run_id=self._run_id)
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
        self._last_report = None
        self._running_binary = None
        self._set_report_actions_enabled(False)
        self.run_status.setText(f"Erro (exit {exit_code}): {message}")
        self.summary_label.setText(
            f"A execução falhou (código SandboxLab {exit_code})."
        )
        hint = ""
        if "simbólicas" in message or "symlink" in message.casefold():
            hint = " Escolha o ficheiro real através de Procurar…"
        self.context_label.setText(message + hint)
        self.resources_label.setText("Não foi produzido um relatório completo.")
        self._show_result_output()
        # Mesmo quando a execução é recusada (ex.: .exe em Linux), a
        # análise estática continua a ser mostrada — é evidência útil.
        static_data = self._static_for_current_binary()
        if static_data:
            self._show_static_analysis(static_data)

    def _stop_timer(self) -> None:
        timer = getattr(self, "_timer", None)
        if timer is not None:
            timer.stop()
        log_timer = getattr(self, "_log_timer", None)
        if log_timer is not None:
            log_timer.stop()
        try:
            self._follow_log()  # the last lines
            partial = getattr(self, "_log_partial", {})
            for stream, data in partial.items():
                if data:
                    self._append_log_line(stream, data)
            self._log_partial = {"stdout": b"", "stderr": b""}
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
        if getattr(self, "_running_binary", None):
            self.summary_label.setText(
                f"Execução {self._run_id} em curso… {self._elapsed_s:.0f} s "
                f"(timeout {limit})\nPrograma: {self._running_binary}"
            )

    @staticmethod
    def _read_log_bytes(path, offset: int) -> tuple[bytes, int]:
        """Ler bytes novos sem decodificar: evita partir caracteres UTF-8."""
        try:
            with path.open("rb") as fh:
                fh.seek(offset)
                data = fh.read(200_000)
                return data, fh.tell()
        except OSError:
            return b"", offset

    def _append_log_line(self, stream: str, data: bytes) -> None:
        text = data.decode("utf-8", errors="replace")
        widget = self.stdout_text if stream == "stdout" else self.stderr_text
        widget.appendPlainText(text)
        widget.moveCursor(QTextCursor.MoveOperation.End)

    def _follow_log(self) -> None:
        """Mostrar a saída em direto sem juntar linhas parciais (D40)."""
        from ..core.runlog import stderr_path, stdout_path

        run_id = getattr(self, "_run_id", None)
        if not run_id:
            return
        offsets = getattr(self, "_log_offsets", {"stdout": 0, "stderr": 0})
        partial = getattr(self, "_log_partial", {"stdout": b"", "stderr": b""})
        for stream, path in (
            ("stdout", stdout_path(run_id)),
            ("stderr", stderr_path(run_id)),
        ):
            data, offsets[stream] = self._read_log_bytes(path, offsets[stream])
            if not data:
                continue
            buffer = partial[stream] + data
            *complete, partial[stream] = buffer.split(b"\n")
            if complete:
                self._append_log_line(stream, b"\n".join(complete))
        self._log_offsets = offsets
        self._log_partial = partial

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
        self._show_result_output()

    # ------------------------------------------------------------------ #
    # Tab 2: Resultado
    # ------------------------------------------------------------------ #
    def _build_result_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)

        self.summary_label = QLabel("Ainda não há execuções nesta sessão.")
        self.summary_label.setTextFormat(Qt.PlainText)
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)
        self.context_label = QLabel(
            "Escolha um programa na aba Executar. A saída aparece aqui enquanto corre."
        )
        self.context_label.setTextFormat(Qt.PlainText)
        self.context_label.setWordWrap(True)
        layout.addWidget(self.context_label)
        self.explanation_label = QLabel("")
        self.explanation_label.setTextFormat(Qt.PlainText)
        self.explanation_label.setWordWrap(True)
        layout.addWidget(self.explanation_label)

        self.result_tabs = QTabWidget()
        layout.addWidget(self.result_tabs, stretch=1)

        # Saída fica numa página própria: o utilizador não precisa percorrer
        # tabelas de diagnóstico para ver stdout/stderr durante a execução.
        output_page = QWidget()
        output_layout = QVBoxLayout(output_page)
        output_layout.addWidget(
            QLabel("Saída do programa — NÃO CONFIÁVEL: é dado, nunca instrução.")
        )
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
        stdout_box = QGroupBox("stdout")
        stdout_layout = QVBoxLayout(stdout_box)
        stdout_layout.addWidget(self.stdout_text)
        stderr_box = QGroupBox("stderr")
        stderr_layout = QVBoxLayout(stderr_box)
        stderr_layout.addWidget(self.stderr_text)
        splitter.addWidget(stdout_box)
        splitter.addWidget(stderr_box)
        splitter.setSizes([300, 160])
        output_layout.addWidget(splitter, stretch=1)

        output_actions = QHBoxLayout()
        copy_stdout = QPushButton("Copiar stdout")
        copy_stdout.clicked.connect(lambda: self._copy_output("stdout"))
        copy_stderr = QPushButton("Copiar stderr")
        copy_stderr.clicked.connect(lambda: self._copy_output("stderr"))
        save_output = QPushButton("Guardar saída…")
        save_output.clicked.connect(self._save_output)
        output_actions.addWidget(copy_stdout)
        output_actions.addWidget(copy_stderr)
        output_actions.addWidget(save_output)
        output_actions.addStretch(1)
        output_layout.addLayout(output_actions)
        self.result_tabs.addTab(output_page, "Saída ao vivo")

        diagnostic_page = QWidget()
        self._diagnostic_page = diagnostic_page
        diagnostic_layout = QVBoxLayout(diagnostic_page)
        self.resources_label = QLabel("Os recursos aparecem no fim da execução.")
        self.resources_label.setWordWrap(True)
        diagnostic_layout.addWidget(self.resources_label)
        self.diagnostic_tabs = QTabWidget()
        diagnostic_layout.addWidget(self.diagnostic_tabs, stretch=1)

        files_page = QWidget()
        files_layout = QVBoxLayout(files_page)
        self.files_tree = QTreeWidget()
        self.files_tree.setHeaderLabels(["Ficheiros alterados", "Tamanho"])
        self.files_tree.setColumnWidth(0, 420)
        files_layout.addWidget(self.files_tree, stretch=2)
        files_layout.addWidget(QLabel("Ficheiros usados pelo programa (observado):"))
        self.accessed_table = QTableWidget(0, 1)
        self.accessed_table.setHorizontalHeaderLabels(["Ficheiro"])
        self.accessed_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch
        )
        self.accessed_table.setMaximumHeight(180)
        files_layout.addWidget(self.accessed_table, stretch=1)
        self.diagnostic_tabs.addTab(files_page, "Ficheiros")

        syscalls_page = QWidget()
        syscalls_layout = QVBoxLayout(syscalls_page)
        self.syscalls_label = QLabel(
            "Tentativas de fuga / syscalls bloqueadas (observado):"
        )
        syscalls_layout.addWidget(self.syscalls_label)
        self.syscalls_text = QPlainTextEdit()
        self.syscalls_text.setReadOnly(True)
        self.syscalls_text.setMaximumHeight(110)
        self.syscalls_text.setPlaceholderText(
            "(nenhuma observada — ativa a observação de syscalls)"
        )
        syscalls_layout.addWidget(self.syscalls_text)
        self.trace_table = QTableWidget(0, 6)
        self.trace_table.setHorizontalHeaderLabels(
            ["Syscall", "Argumentos", "Resultado", "Errno", "PID", "Contagem"]
        )
        self.trace_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.trace_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        syscalls_layout.addWidget(self.trace_table, stretch=1)
        self.diagnostic_tabs.addTab(syscalls_page, "Syscalls")

        network_page = QWidget()
        network_layout = QVBoxLayout(network_page)
        network_layout.addWidget(
            QLabel("Destinos observados (não significa autorizados):")
        )
        self.network_table = QTableWidget(0, 4)
        self.network_table.setHorizontalHeaderLabels(
            ["Destino", "Porto", "Protocolo", "Tentativas"]
        )
        self.network_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.Stretch
        )
        network_layout.addWidget(self.network_table, stretch=1)
        self.diagnostic_tabs.addTab(network_page, "Rede")

        replay_page = QWidget()
        replay_layout = QVBoxLayout(replay_page)
        replay_layout.addWidget(QLabel("Comando e hash para repetir a execução:"))
        self.replay_text = QPlainTextEdit()
        self.replay_text.setReadOnly(True)
        self.replay_text.setPlaceholderText("(sem comando de repetição)")
        replay_layout.addWidget(self.replay_text, stretch=1)
        copy_replay = QPushButton("Copiar comando")
        copy_replay.clicked.connect(self._copy_replay)
        replay_layout.addWidget(copy_replay)
        self.diagnostic_tabs.addTab(replay_page, "Replay")

        static_page = QWidget()
        self._static_page = static_page
        static_layout = QVBoxLayout(static_page)
        static_layout.addWidget(
            QLabel("Análise estática (o ficheiro não foi executado para isto):")
        )
        self.static_text = QPlainTextEdit()
        self.static_text.setReadOnly(True)
        self.static_text.setFont(mono)
        self.static_text.setPlaceholderText(
            "(sem análise estática — usa «Analisar (1 clique)» na aba Executar)"
        )
        static_layout.addWidget(self.static_text, stretch=1)
        self.diagnostic_tabs.addTab(static_page, "Estática")

        comparison_page = QWidget()
        self.comparison_page = comparison_page
        comparison_layout = QVBoxLayout(comparison_page)
        self.comparison_summary = QLabel(
            "Selecione duas execuções no Histórico e clique Comparar."
        )
        self.comparison_summary.setTextFormat(Qt.PlainText)
        self.comparison_summary.setWordWrap(True)
        comparison_layout.addWidget(self.comparison_summary)
        self.comparison_text = QPlainTextEdit()
        self.comparison_text.setReadOnly(True)
        self.comparison_text.setFont(mono)
        self.comparison_text.setPlaceholderText(
            "A comparação não prova reprodutibilidade nem segurança."
        )
        comparison_layout.addWidget(self.comparison_text, stretch=1)
        copy_comparison = QPushButton("Copiar comparação JSON")
        copy_comparison.clicked.connect(self._copy_comparison)
        comparison_layout.addWidget(copy_comparison)
        self.diagnostic_tabs.addTab(comparison_page, "Comparação")
        self.result_tabs.addTab(diagnostic_page, "Diagnóstico")

        report_actions = QHBoxLayout()
        self.save_report_button = QPushButton("Guardar JSON…")
        self.save_report_button.clicked.connect(self._save_report_json)
        self.copy_report_button = QPushButton("Copiar relatório JSON")
        self.copy_report_button.clicked.connect(self._copy_report_json)
        self.open_report_button = QPushButton("Abrir pasta do relatório")
        self.open_report_button.clicked.connect(self._open_report_folder)
        report_actions.addWidget(self.save_report_button)
        report_actions.addWidget(self.copy_report_button)
        report_actions.addWidget(self.open_report_button)
        report_actions.addStretch(1)
        layout.addLayout(report_actions)
        self._set_report_actions_enabled(False)
        return w

    def _set_report_actions_enabled(self, enabled: bool) -> None:
        for name in ("save_report_button", "copy_report_button", "open_report_button"):
            button = getattr(self, name, None)
            if button is not None:
                button.setEnabled(enabled)

    def _save_output(self) -> None:
        run_id = getattr(self, "_run_id", None) or "saida"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Guardar stdout e stderr",
            f"{run_id}-saida.txt",
            "Texto (*.txt)",
        )
        if not path:
            return
        data = (
            "===== stdout =====\n"
            + self.stdout_text.toPlainText()
            + "\n===== stderr =====\n"
            + self.stderr_text.toPlainText()
            + "\n"
        )
        try:
            from pathlib import Path

            Path(path).write_text(data, encoding="utf-8")
        except OSError as exc:
            self.statusBar().showMessage(f"Não consegui guardar a saída: {exc}", 6000)
            return
        self.statusBar().showMessage(f"Saída guardada em {path}", 5000)

    def _open_report_folder(self) -> None:
        if self._last_report is None:
            return
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices

        from ..core.runlog import run_dir

        folder = run_dir(self._last_report.run_id)
        if not folder.is_dir():
            self.statusBar().showMessage(
                "A pasta do relatório não está disponível.", 5000
            )
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))):
            self.statusBar().showMessage(f"Pasta do relatório: {folder}", 6000)

    def _report_json_text(self) -> str | None:
        if self._last_report is None:
            return None
        import json

        return json.dumps(
            self._last_report.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
        )

    def _copy_report_json(self) -> None:
        """The report is the deliverable: put it in the clipboard."""
        data = self._report_json_text()
        if data is None:
            return
        QApplication.clipboard().setText(data)
        self.statusBar().showMessage(
            "Relatório JSON copiado para a área de transferência", 4000
        )

    def _save_report_json(self) -> None:
        data = self._report_json_text()
        if data is None:
            return
        run_id = getattr(self._last_report, "run_id", "relatorio")
        path, _ = QFileDialog.getSaveFileName(
            self, "Guardar relatório JSON", f"{run_id}.json", "JSON (*.json)"
        )
        if not path:
            return
        try:
            from pathlib import Path

            Path(path).write_text(data, encoding="utf-8")
        except OSError as exc:
            self.statusBar().showMessage(f"Não consegui guardar: {exc}", 6000)
            return
        self.statusBar().showMessage(f"Relatório guardado em {path}", 5000)

    def _copy_replay(self) -> None:
        command = self.replay_text.toPlainText().strip()
        if not command:
            return
        QApplication.clipboard().setText(command)
        self.statusBar().showMessage("Comando de repetição copiado", 3000)

    def _copy_output(self, stream: str) -> None:
        widget = self.stdout_text if stream == "stdout" else self.stderr_text
        QApplication.clipboard().setText(widget.toPlainText())
        self.statusBar().showMessage(f"{stream} copiada", 3000)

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
        detail_lines = list(lines)
        detail_lines += [f"  • {reason}" for reason in r.risk.reasons]
        detail_lines += [f"  ⚠ {warning}" for warning in r.warnings]
        if r.monitors_unavailable:
            detail_lines.append(
                "  Monitores indisponíveis: " + "; ".join(r.monitors_unavailable)
            )
        self._set_summary(
            detail_lines[0], detail_lines[1], _RISK_COLORS.get(risk, QColor("#424242"))
        )
        self.summary_label.setText("\n".join(detail_lines))

        context: list[str] = [f"Rede: {r.network.mode.value}"]
        if r.network.unavailable_reason:
            context.append(
                f"monitor de rede indisponível: {r.network.unavailable_reason}"
            )
        if r.vm:
            context.append(
                f"VM: {r.vm.get('image_version', '?')} — boot "
                f"{r.vm.get('boot_ms', '?')} ms"
            )
        context.append(f"código SandboxLab: {r.sandboxlab_exit_code}")
        if r.error:
            context.append(f"erro: {r.error}")
        self.context_label.setText(" · ".join(context))

        explanation = list(getattr(r, "explanation", []) or [])
        if not explanation:
            from ..core.static_analysis import explain_report

            explanation = explain_report(r)
        self.explanation_label.setText(
            "Em linguagem simples:\n" + "\n".join(f"• {line}" for line in explanation)
            if explanation
            else ""
        )
        static_data = getattr(r, "static", None)
        if static_data:
            self.static_text.setPlainText(self._format_static(static_data))
        else:
            self.static_text.setPlainText(
                "(este relatório não inclui bloco static — execuções novas incluem-no)"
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

        self.trace_table.setRowCount(0)
        for record in r.syscalls_trace:
            row = self.trace_table.rowCount()
            self.trace_table.insertRow(row)
            values = [
                record.name,
                record.args,
                str(record.result) if record.result is not None else "",
                record.errno or "",
                str(record.pid) if record.pid is not None else "",
                str(record.count),
            ]
            for col, value in enumerate(values):
                self.trace_table.setItem(row, col, QTableWidgetItem(value))
        if r.syscalls_trace_truncated:
            row = self.trace_table.rowCount()
            self.trace_table.insertRow(row)
            self.trace_table.setItem(row, 0, QTableWidgetItem("… lista truncada"))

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
        replay = getattr(r, "replay", None)
        command = ""
        if replay is not None:
            command = replay.replay or " ".join(replay.command)
            if replay.binary_sha256:
                command += f"\n# sha256 do programa: {replay.binary_sha256}"
        self.replay_text.setPlainText(command)
        self.stdout_text.setPlainText(r.output.stdout)
        self.stderr_text.setPlainText(r.output.stderr)
        if r.output.truncated:
            self.stderr_text.appendPlainText("\n[saída truncada pelo limite do perfil]")
        self._running_binary = None
        self._set_report_actions_enabled(True)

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
        self.refresh_history_btn = QPushButton("Atualizar")
        self.refresh_history_btn.clicked.connect(self._start_history_refresh)
        open_btn = QPushButton("Abrir relatório selecionado")
        open_btn.clicked.connect(self._open_selected_run)
        self.compare_history_btn = QPushButton("Comparar 2 execuções")
        self.compare_history_btn.setEnabled(False)
        self.compare_history_btn.clicked.connect(self._compare_selected_runs)
        buttons.addWidget(self.refresh_history_btn)
        buttons.addWidget(open_btn)
        buttons.addWidget(self.compare_history_btn)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.history_search = QLineEdit()
        self.history_search.setPlaceholderText(
            "Filtrar por run_id, programa, perfil ou risco…"
        )
        self.history_search.textChanged.connect(self._apply_history_filter)
        layout.addWidget(self.history_search)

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
        self.history_table.setSelectionMode(
            QTableWidget.SelectionMode.ExtendedSelection
        )
        self.history_table.itemSelectionChanged.connect(self._update_compare_selection)
        self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.history_table.setSortingEnabled(True)
        self.history_table.doubleClicked.connect(self._open_selected_run)
        layout.addWidget(self.history_table)
        return w

    def _fill_history(self, runs: list[dict]) -> None:
        self._all_runs = runs
        self.history_table.setSortingEnabled(False)
        self.history_table.setRowCount(0)
        for run in runs:
            values = [
                run.get("run_id", ""),
                (run.get("started_at", "") or "")[:19].replace("T", " "),
                run.get("binary", ""),
                run.get("profile", ""),
                str(run.get("exit_code")),
                run.get("risk", "?"),
            ]
            row = self.history_table.rowCount()
            self.history_table.insertRow(row)
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 5 and value in _RISK_COLORS:
                    item.setForeground(_RISK_COLORS[value])
                self.history_table.setItem(row, col, item)
        self.history_table.setSortingEnabled(True)
        self._apply_history_filter()

    def _apply_history_filter(self, _text: str = "") -> None:
        needle = self.history_search.text().strip().casefold()
        for row in range(self.history_table.rowCount()):
            match = not needle or any(
                needle in (self.history_table.item(row, col).text().casefold())
                for col in range(self.history_table.columnCount())
                if self.history_table.item(row, col) is not None
            )
            self.history_table.setRowHidden(row, not match)

    def _refresh_history(self) -> None:
        """Versão síncrona (usada no fim de uma execução e nos testes)."""
        from ..report.store import list_runs

        self._fill_history(list_runs(100))

    def _start_history_refresh(self) -> None:
        """Atualizar o histórico sem bloquear a interface."""
        thread = getattr(self, "_history_thread", None)
        if thread is not None and thread.isRunning():
            return
        self.refresh_history_btn.setEnabled(False)
        self._history_thread = QThread(self)
        self._history_worker = HistoryWorker()
        self._history_worker.moveToThread(self._history_thread)
        self._history_thread.started.connect(self._history_worker.run)
        self._history_worker.loaded.connect(self._on_history_loaded)
        self._history_worker.loaded.connect(self._history_thread.quit)
        self._history_thread.start()

    def _on_history_loaded(self, runs: list[dict]) -> None:
        self._fill_history(runs)
        self.refresh_history_btn.setEnabled(True)

    def _selected_run_ids(self) -> list[str]:
        rows = sorted({item.row() for item in self.history_table.selectedItems()})
        return [
            self.history_table.item(row, 0).text()
            for row in rows
            if self.history_table.item(row, 0) is not None
        ]

    def _update_compare_selection(self) -> None:
        running = self._compare_thread is not None and self._compare_thread.isRunning()
        self.compare_history_btn.setEnabled(
            len(self._selected_run_ids()) == 2 and not running
        )

    def _compare_selected_runs(self) -> None:
        run_ids = self._selected_run_ids()
        if len(run_ids) != 2:
            self.statusBar().showMessage(
                "Selecione exatamente duas execuções para comparar.", 5000
            )
            return
        if self._compare_thread is not None and self._compare_thread.isRunning():
            return
        self.compare_history_btn.setEnabled(False)
        self.comparison_summary.setText(f"A comparar {run_ids[0]} com {run_ids[1]}…")
        self._compare_thread = QThread(self)
        self._compare_worker = ComparisonWorker(*run_ids)
        self._compare_worker.moveToThread(self._compare_thread)
        self._compare_thread.started.connect(self._compare_worker.run)
        self._compare_worker.compared.connect(self._on_comparison)
        self._compare_worker.failed.connect(self._on_comparison_failed)
        self._compare_worker.compared.connect(self._compare_thread.quit)
        self._compare_worker.failed.connect(self._compare_thread.quit)
        self._compare_thread.start()

    def _on_comparison(self, result: dict) -> None:
        import json

        self.comparison_summary.setText(
            f"{result['left_run_id']} ↔ {result['right_run_id']} — "
            f"{result['classification']} · complete={result['complete']}. "
            "Comparação de evidências, não prova de reprodutibilidade."
        )
        self.comparison_text.setPlainText(
            json.dumps(result, ensure_ascii=False, indent=2)
        )
        self.compare_history_btn.setEnabled(True)
        self.result_tabs.setCurrentIndex(1)
        self.diagnostic_tabs.setCurrentWidget(self.comparison_page)
        tabs = self.centralWidget()
        if isinstance(tabs, QTabWidget):
            tabs.setCurrentIndex(1)

    def _on_comparison_failed(self, message: str) -> None:
        self.comparison_summary.setText(f"Falha na comparação: {message}")
        self.compare_history_btn.setEnabled(True)
        self.statusBar().showMessage(f"Falha na comparação: {message}", 6000)

    def _copy_comparison(self) -> None:
        data = self.comparison_text.toPlainText()
        if not data:
            return
        QApplication.clipboard().setText(data)
        self.statusBar().showMessage(
            "Comparação copiada para a área de transferência", 4000
        )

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
        self._apply_theme()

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
    # Menu, atalhos, persistência e tema
    # ------------------------------------------------------------------ #
    def _build_menu(self) -> None:
        bar = self.menuBar()
        run_menu = bar.addMenu("&Execução")
        for label, shortcut, callback in (
            ("&Executar", "Ctrl+Return", self._start_run),
            ("&Cancelar", "Esc", self._cancel_run),
            ("&Repetir última execução", "Ctrl+R", self._repeat_last_run),
        ):
            action = QAction(label, self)
            action.setShortcut(shortcut)
            action.triggered.connect(callback)
            run_menu.addAction(action)
        help_menu = bar.addMenu("&Ajuda")
        action = QAction("&Sobre o SandboxLab", self)
        action.triggered.connect(self._show_about)
        help_menu.addAction(action)

    def _repeat_last_run(self) -> None:
        kwargs = getattr(self, "_last_request_kwargs", None)
        if not kwargs:
            self.statusBar().showMessage(
                "Ainda não houve uma execução nesta sessão.", 3000
            )
            return
        self.binary_edit.setText(str(kwargs.get("binary", "")))
        self.entrypoint_edit.setText(str(kwargs.get("entrypoint") or ""))
        self.args_edit.setText(" ".join(kwargs.get("args") or []))
        profile = kwargs.get("profile")
        if profile:
            index = self.profile_combo.findText(str(profile))
            if index >= 0:
                self.profile_combo.setCurrentIndex(index)
        if kwargs.get("timeout_s"):
            self.timeout_spin.setValue(int(kwargs["timeout_s"]))
        self._start_run()

    @staticmethod
    def _show_about() -> None:
        from .. import __version__

        QMessageBox.about(
            None,
            "SandboxLab",
            f"SandboxLab {__version__}\n\n"
            "Sandbox leve e descartável. O relatório nunca declara um "
            "programa «seguro» — dá apenas evidências.\n\n"
            "Documentação: docs/USAGE.md",
        )

    @staticmethod
    def _settings() -> QSettings:
        return QSettings("SandboxLab", "SandboxLab")

    def _save_form_state(self) -> None:
        """Guardar apenas campos não perigosos entre sessões."""
        settings = self._settings()
        settings.setValue("binary", self.binary_edit.text())
        settings.setValue("entrypoint", self.entrypoint_edit.text())
        settings.setValue("profile", self.profile_combo.currentText())
        settings.setValue("timeout_s", self.timeout_spin.value())
        settings.sync()

    def _restore_form_state(self) -> None:
        settings = self._settings()
        self.binary_edit.setText(settings.value("binary", "", type=str))
        self.entrypoint_edit.setText(settings.value("entrypoint", "", type=str))
        profile = settings.value("profile", "", type=str)
        if profile:
            index = self.profile_combo.findText(profile)
            if index >= 0:
                self.profile_combo.setCurrentIndex(index)
        timeout = settings.value("timeout_s", 0, type=int)
        self.timeout_spin.setValue(timeout if 0 <= timeout <= 3600 else 0)

    def _apply_theme(self) -> None:
        """Tema escuro alinhado com a consola web; modo leve não o aplica."""
        if self.light_mode:
            self.setStyleSheet("")
            return
        self.setStyleSheet(
            """
            QWidget { background: #0d1117; color: #e6edf3; }
            QTabWidget::pane { border: 1px solid #30363d; }
            QTabBar::tab { background: #161b22; color: #8b949e;
                           padding: 6px 12px; border: 1px solid #30363d; }
            QTabBar::tab:selected { background: #1c2330; color: #e6edf3;
                                    border-bottom-color: #58a6ff; }
            QTableWidget, QTreeWidget, QPlainTextEdit, QListWidget {
                background: #0b0f14; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 4px; }
            QLineEdit, QSpinBox, QComboBox {
                background: #0b0f14; color: #e6edf3;
                border: 1px solid #30363d; border-radius: 4px; padding: 2px 4px; }
            QPushButton { background: #21262d; color: #e6edf3;
                          border: 1px solid #30363d; border-radius: 4px;
                          padding: 4px 8px; }
            QPushButton:disabled { color: #8b949e; }
            QGroupBox { border: 1px solid #30363d; border-radius: 4px;
                        margin-top: 8px; }
            QGroupBox::title { subcontrol-origin: margin; left: 8px; }
            QStatusBar { color: #8b949e; }
            """
        )

    def _stop_qthread(self, thread) -> None:
        """Parar uma QThread com prazo; avisar se não obedecer."""
        if thread is None or not thread.isRunning():
            return
        QApplication.processEvents()  # entrega os quit() em fila
        thread.quit()
        if not thread.wait(2000):
            print(
                "SandboxLab: aviso — uma thread auxiliar não parou a tempo; "
                "o relatório da execução pode ficar incompleto.",
                flush=True,
            )

    def closeEvent(self, event) -> None:
        """Pedir cancelamento e parar todas as threads antes de fechar.

        `QThread.quit()` só para o event loop: NÃO interrompe a chamada
        bloqueante do worker. Por isso o cancel_event é sinalizado primeiro.
        """
        cancel = getattr(self, "_cancel", None)
        if cancel is not None:
            cancel.set()
        for timer in (getattr(self, "_timer", None), getattr(self, "_log_timer", None)):
            if timer is not None:
                timer.stop()
        seen: set[int] = set()
        for thread in (
            getattr(self, "_run_thread", None),
            getattr(self, "_run_thread_before", None),
            getattr(self, "_probe_thread", None),
            getattr(self, "_history_thread", None),
            getattr(self, "_compare_thread", None),
        ):
            if thread is None or id(thread) in seen:
                continue
            seen.add(id(thread))
            self._stop_qthread(thread)
        self._save_form_state()
        super().closeEvent(event)
