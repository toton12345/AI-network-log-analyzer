"""NOC Log Analyzer - desktop app.

Built for Windows; also runs on Linux and macOS. The AI report uses a local
Ollama server, so logs stay on this PC unless you point it at another server.
"""
from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, QThread, Signal
from PySide6.QtGui import QAction, QColor, QFont, QKeySequence, QTextCharFormat, QTextCursor, QTextFormat
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from loganalyzer import __version__
from loganalyzer.masking import IPMasker
from loganalyzer.ollama_client import DEFAULT_URL, OllamaError, chat_stream, list_models, strip_think
from loganalyzer.parser import AnalysisResult, analyze, summary_text
from loganalyzer.prompt import build_messages, chars_for_context

APP_NAME = "NOC Log Analyzer"
LARGE_FILE_BYTES = 50 * 1024 * 1024
MAX_TABLE_ROWS = 20000
SEVERITY_COLORS = {
    "critical": QColor("#f8d7da"),
    "major": QColor("#ffe0b2"),
    "minor": QColor("#fff3cd"),
    "info": QColor("#e8f5e9"),
}
EVENT_COLUMNS = ["Line", "Time", "Category", "Object", "State", "Severity", "Message"]


def mono_font() -> QFont:
    font = QFont("Consolas", 10)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


class ModelListWorker(QThread):
    loaded = Signal(list)
    failed = Signal(str)

    def __init__(self, url: str) -> None:
        super().__init__()
        self.url = url

    def run(self) -> None:
        try:
            self.loaded.emit(list_models(self.url))
        except OllamaError as exc:
            self.failed.emit(str(exc))


class AIWorker(QThread):
    chunk = Signal(str)
    failed = Signal(str)
    completed = Signal()

    def __init__(self, url: str, model: str, messages: list[dict], num_ctx: int) -> None:
        super().__init__()
        self.url = url
        self.model = model
        self.messages = messages
        self.num_ctx = num_ctx
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def run(self) -> None:
        try:
            for piece in chat_stream(
                self.url, self.model, self.messages, num_ctx=self.num_ctx, should_stop=lambda: self._stop
            ):
                self.chunk.emit(piece)
            self.completed.emit()
        except OllamaError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # keep the GUI alive on any unexpected error
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.settings = QSettings("NOCLogAnalyzer", "NOCLogAnalyzer")
        self.result: AnalysisResult | None = None
        self.lines: list[str] = []
        self.dirty = True
        self.current_file: Path | None = None
        self.report_raw = ""
        self.report_md = ""
        self.masker: IPMasker | None = None
        self.ai_worker: AIWorker | None = None
        self.model_worker: ModelListWorker | None = None

        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self.resize(1400, 850)
        self.setAcceptDrops(True)
        self._build_ui()
        self._load_settings()
        self._update_buttons()
        self.refresh_models()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        toolbar = QToolBar("Main")
        toolbar.setMovable(False)
        self.addToolBar(toolbar)

        self.act_open = QAction("Open log", self, shortcut=QKeySequence.StandardKey.Open, triggered=self.open_file)
        self.act_analyze = QAction("Analyze (F5)", self, shortcut="F5", triggered=self.run_analysis)
        self.act_ai = QAction("AI report (F6)", self, shortcut="F6", triggered=self.start_ai)
        self.act_stop = QAction("Stop", self, triggered=self.stop_ai)
        self.act_copy = QAction("Copy report", self, triggered=self.copy_report)
        self.act_export = QAction("Export report", self, shortcut=QKeySequence.StandardKey.Save, triggered=self.export_report)
        self.act_clear = QAction("Clear", self, triggered=self.clear_all)
        for act in (self.act_open, self.act_analyze, self.act_ai, self.act_stop, self.act_copy, self.act_export, self.act_clear):
            toolbar.addAction(act)

        # Settings row
        self.url_edit = QLineEdit()
        self.url_edit.setMinimumWidth(200)
        self.url_edit.editingFinished.connect(self.refresh_models)
        self.model_combo = QComboBox()
        self.model_combo.setEditable(True)
        self.model_combo.setMinimumWidth(200)
        refresh_btn = QPushButton("Refresh models")
        refresh_btn.clicked.connect(self.refresh_models)
        self.ctx_spin = QSpinBox()
        self.ctx_spin.setRange(2048, 131072)
        self.ctx_spin.setSingleStep(2048)
        self.ctx_spin.setToolTip("Model context size in tokens. Bigger fits more log lines but needs more RAM.")
        self.flap_spin = QSpinBox()
        self.flap_spin.setRange(2, 100)
        self.flap_spin.setToolTip("An interface or peer that goes down this many times counts as flapping.")
        self.mask_check = QCheckBox("Mask IPs")
        self.mask_check.setToolTip(
            "Replace IP addresses with tokens (IP_001...) before sending to the AI.\n"
            "Use this with a remote Ollama server. The report shows the real IPs again."
        )
        self.question_edit = QLineEdit()
        self.question_edit.setPlaceholderText("Optional question for the AI, e.g. why did BGP drop at 10:02?")

        settings_row = QHBoxLayout()
        for label, widget in (
            ("Ollama URL", self.url_edit),
            ("Model", self.model_combo),
        ):
            settings_row.addWidget(QLabel(label))
            settings_row.addWidget(widget)
        settings_row.addWidget(refresh_btn)
        settings_row.addWidget(QLabel("Context"))
        settings_row.addWidget(self.ctx_spin)
        settings_row.addWidget(QLabel("Flap threshold"))
        settings_row.addWidget(self.flap_spin)
        settings_row.addWidget(self.mask_check)
        settings_row.addStretch(1)

        question_row = QHBoxLayout()
        question_row.addWidget(QLabel("Question"))
        question_row.addWidget(self.question_edit)

        # Left: log, events, summary
        self.log_edit = QPlainTextEdit()
        self.log_edit.setFont(mono_font())
        self.log_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.log_edit.setPlaceholderText("Open a log file (Ctrl+O), drag one onto this window, or paste log text here.")
        self.log_edit.setAcceptDrops(False)  # let the window handle file drops
        self.log_edit.textChanged.connect(self._on_log_changed)

        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter events (any column)...")
        self.filter_edit.textChanged.connect(self._apply_filter)
        self.events_table = QTableWidget(0, len(EVENT_COLUMNS))
        self.events_table.setHorizontalHeaderLabels(EVENT_COLUMNS)
        self.events_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.events_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.events_table.verticalHeader().setVisible(False)
        self.events_table.setWordWrap(False)
        self.events_table.setTextElideMode(Qt.TextElideMode.ElideRight)
        header = self.events_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(len(EVENT_COLUMNS) - 1, QHeaderView.ResizeMode.Stretch)
        self.events_table.cellDoubleClicked.connect(self._on_event_double_clicked)
        events_page = QWidget()
        events_layout = QVBoxLayout(events_page)
        events_layout.setContentsMargins(0, 0, 0, 0)
        events_layout.addWidget(self.filter_edit)
        events_layout.addWidget(self.events_table)

        self.summary_view = QPlainTextEdit()
        self.summary_view.setReadOnly(True)
        self.summary_view.setFont(mono_font())
        self.summary_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)

        self.tabs = QTabWidget()
        self.tabs.addTab(self.log_edit, "Log")
        self.tabs.addTab(events_page, "Events")
        self.tabs.addTab(self.summary_view, "Summary")

        # Right: AI report
        self.report_view = QTextEdit()
        self.report_view.setReadOnly(True)
        self.report_view.setPlaceholderText("Press Analyze, then AI report. The report streams here.")
        report_page = QWidget()
        report_layout = QVBoxLayout(report_page)
        report_layout.setContentsMargins(0, 0, 0, 0)
        report_layout.addWidget(QLabel("AI report"))
        report_layout.addWidget(self.report_view)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.tabs)
        splitter.addWidget(report_page)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.addLayout(settings_row)
        layout.addLayout(question_row)
        layout.addWidget(splitter, 1)
        self.setCentralWidget(central)
        self.statusBar().showMessage("Ready")

    def _load_settings(self) -> None:
        self.url_edit.setText(self.settings.value("ollama_url", DEFAULT_URL))
        self.model_combo.setEditText(self.settings.value("model", "llama3.1:8b"))
        self.ctx_spin.setValue(int(self.settings.value("num_ctx", 8192)))
        self.flap_spin.setValue(int(self.settings.value("flap_threshold", 3)))
        self.mask_check.setChecked(self.settings.value("mask_ips", "false") == "true")

    def _save_settings(self) -> None:
        self.settings.setValue("ollama_url", self.url_edit.text().strip())
        self.settings.setValue("model", self.model_combo.currentText().strip())
        self.settings.setValue("num_ctx", self.ctx_spin.value())
        self.settings.setValue("flap_threshold", self.flap_spin.value())
        self.settings.setValue("mask_ips", "true" if self.mask_check.isChecked() else "false")

    def _update_buttons(self) -> None:
        running = self.ai_worker is not None and self.ai_worker.isRunning()
        self.act_ai.setEnabled(not running)
        self.act_analyze.setEnabled(not running)
        self.act_open.setEnabled(not running)
        self.act_clear.setEnabled(not running)
        self.act_stop.setEnabled(running)
        has_output = bool(self.result) or bool(self.report_md)
        self.act_export.setEnabled(has_output and not running)
        self.act_copy.setEnabled(bool(self.report_md) and not running)

    # ------------------------------------------------------------- files
    def dragEnterEvent(self, event) -> None:  # noqa: N802 (Qt name)
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:  # noqa: N802
        urls = [u for u in event.mimeData().urls() if u.isLocalFile()]
        if urls:
            self.load_file(Path(urls[0].toLocalFile()))

    def open_file(self) -> None:
        start = str(self.current_file.parent) if self.current_file else self.settings.value("last_dir", "")
        path, _ = QFileDialog.getOpenFileName(
            self, "Open log file", start, "Log files (*.log *.txt *.syslog *.cfg);;All files (*)"
        )
        if path:
            self.load_file(Path(path))

    def load_file(self, path: Path) -> None:
        try:
            size = path.stat().st_size
            if size > LARGE_FILE_BYTES:
                answer = QMessageBox.question(
                    self,
                    APP_NAME,
                    f"{path.name} is {size / 1024 / 1024:.0f} MB. Large files load slowly. Open it anyway?",
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.critical(self, APP_NAME, f"Cannot open {path}:\n{exc}")
            return
        self.current_file = path
        self.settings.setValue("last_dir", str(path.parent))
        self.log_edit.setPlainText(text)
        self.tabs.setCurrentIndex(0)
        self.setWindowTitle(f"{APP_NAME} {__version__} - {path.name}")
        self.statusBar().showMessage(f"Loaded {path} ({len(text.splitlines())} lines)")
        self.run_analysis()

    def _on_log_changed(self) -> None:
        self.dirty = True

    # ---------------------------------------------------------- analysis
    def run_analysis(self) -> bool:
        text = self.log_edit.toPlainText()
        if not text.strip():
            self.statusBar().showMessage("No log text. Open a file or paste log lines first.")
            return False
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            self.lines = text.splitlines()
            self.result = analyze(self.lines, flap_threshold=self.flap_spin.value())
            self.summary_view.setPlainText(summary_text(self.result))
            self._fill_events_table(self.result)
            self.dirty = False
        finally:
            QApplication.restoreOverrideCursor()
        r = self.result
        self.statusBar().showMessage(
            f"{len(r.events)} events | critical {r.by_severity.get('critical', 0)}, "
            f"major {r.by_severity.get('major', 0)} | flapping {len(r.flapping)} | still down {len(r.still_down)}"
        )
        self.tabs.setCurrentIndex(2)
        self._update_buttons()
        return True

    def _fill_events_table(self, result: AnalysisResult) -> None:
        table = self.events_table
        table.setSortingEnabled(False)
        events = result.events[:MAX_TABLE_ROWS]
        table.setRowCount(len(events))
        for row, ev in enumerate(events):
            obj = f"{ev.obj} ({ev.detail})" if ev.detail else ev.obj
            values = [ev.line_no, ev.timestamp, ev.category, obj, ev.state, ev.severity, ev.raw.strip()]
            color = SEVERITY_COLORS.get(ev.severity)
            for col, value in enumerate(values):
                item = QTableWidgetItem()
                item.setData(Qt.ItemDataRole.DisplayRole, value)
                if color is not None:
                    item.setBackground(color)
                    item.setForeground(QColor("#000000"))
                table.setItem(row, col, item)
        table.setSortingEnabled(True)
        table.sortItems(0, Qt.SortOrder.AscendingOrder)
        if len(result.events) > MAX_TABLE_ROWS:
            self.statusBar().showMessage(f"Showing the first {MAX_TABLE_ROWS} of {len(result.events)} events.")
        self._apply_filter(self.filter_edit.text())

    def _apply_filter(self, text: str) -> None:
        needle = text.strip().lower()
        table = self.events_table
        for row in range(table.rowCount()):
            if not needle:
                table.setRowHidden(row, False)
                continue
            match = any(
                needle in (table.item(row, col).text().lower() if table.item(row, col) else "")
                for col in range(table.columnCount())
            )
            table.setRowHidden(row, not match)

    def _on_event_double_clicked(self, row: int, _col: int) -> None:
        item = self.events_table.item(row, 0)
        if item is not None:
            self.go_to_line(int(item.data(Qt.ItemDataRole.DisplayRole)))

    def go_to_line(self, line_no: int) -> None:
        block = self.log_edit.document().findBlockByNumber(line_no - 1)
        if not block.isValid():
            return
        cursor = QTextCursor(block)
        self.log_edit.setTextCursor(cursor)
        self.log_edit.centerCursor()
        selection = QTextEdit.ExtraSelection()
        fmt = QTextCharFormat()
        fmt.setBackground(QColor("#fff59d"))
        fmt.setForeground(QColor("#000000"))
        fmt.setProperty(QTextFormat.Property.FullWidthSelection, True)
        selection.format = fmt
        selection.cursor = cursor
        self.log_edit.setExtraSelections([selection])
        self.tabs.setCurrentIndex(0)
        self.log_edit.setFocus()

    # ---------------------------------------------------------------- AI
    def refresh_models(self) -> None:
        if getattr(self, "_closing", False):
            return
        if self.model_worker is not None and self.model_worker.isRunning():
            self._refresh_pending = True  # run again with the current URL when this check ends
            return
        self._refresh_pending = False
        url = self.url_edit.text().strip() or DEFAULT_URL
        self.statusBar().showMessage(f"Checking Ollama at {url} ...")
        self.model_worker = ModelListWorker(url)
        self.model_worker.loaded.connect(self._on_models_loaded)
        self.model_worker.failed.connect(lambda msg: self.statusBar().showMessage(msg))
        self.model_worker.finished.connect(self._on_model_check_finished)
        self.model_worker.start()

    def _on_model_check_finished(self) -> None:
        if getattr(self, "_refresh_pending", False):
            self.refresh_models()

    def _on_models_loaded(self, models: list) -> None:
        current = self.model_combo.currentText().strip()
        self.model_combo.clear()
        self.model_combo.addItems(models)
        if current in models:
            self.model_combo.setCurrentText(current)
        elif models:
            self.model_combo.setCurrentIndex(0)
        else:
            self.model_combo.setEditText(current)
        if models:
            self.statusBar().showMessage(f"Ollama OK: {len(models)} model(s) installed.")
        else:
            self.statusBar().showMessage("Ollama is running but has no models. Run: ollama pull llama3.1:8b")

    def start_ai(self) -> None:
        if self.dirty or self.result is None:
            if not self.run_analysis():
                return
        model = self.model_combo.currentText().strip()
        url = self.url_edit.text().strip() or DEFAULT_URL
        if not model:
            QMessageBox.warning(self, APP_NAME, "Choose a model first (for example llama3.1:8b).")
            return
        num_ctx = self.ctx_spin.value()
        messages = build_messages(self.result, self.lines, chars_for_context(num_ctx), self.question_edit.text())
        self.masker = IPMasker() if self.mask_check.isChecked() else None
        if self.masker:
            messages = [{**m, "content": self.masker.mask(m["content"])} for m in messages]

        self._save_settings()
        self.report_raw = ""
        self.report_md = ""
        self.report_view.clear()
        self.ai_worker = AIWorker(url, model, messages, num_ctx)
        self.ai_worker.chunk.connect(self._on_ai_chunk)
        self.ai_worker.completed.connect(self._on_ai_done)
        self.ai_worker.failed.connect(self._on_ai_failed)
        self.ai_worker.finished.connect(self._update_buttons)
        self.ai_worker.start()
        masked = f", {self.masker.count} IPs masked" if self.masker else ""
        self.statusBar().showMessage(f"Asking {model} ... (prompt {sum(len(m['content']) for m in messages)} chars{masked})")
        self._update_buttons()

    def _on_ai_chunk(self, piece: str) -> None:
        self.report_raw += piece
        cursor = self.report_view.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(piece)
        self.report_view.setTextCursor(cursor)
        self.report_view.ensureCursorVisible()

    def _finish_report(self) -> None:
        text = strip_think(self.report_raw)
        if self.masker:
            text = self.masker.unmask(text)
        self.report_md = text
        self.report_view.setMarkdown(text)

    def _on_ai_done(self) -> None:
        self._finish_report()
        stopped = self.ai_worker is not None and self.ai_worker._stop
        self.statusBar().showMessage("AI report stopped." if stopped else "AI report done.")
        self._update_buttons()

    def _on_ai_failed(self, message: str) -> None:
        if self.report_raw:
            self._finish_report()
        self.statusBar().showMessage("AI report failed.")
        QMessageBox.warning(self, APP_NAME, message)
        self._update_buttons()

    def stop_ai(self) -> None:
        if self.ai_worker is not None and self.ai_worker.isRunning():
            self.ai_worker.stop()
            self.statusBar().showMessage("Stopping after the next piece of text ...")

    # ------------------------------------------------------------ output
    def copy_report(self) -> None:
        if self.report_md:
            QApplication.clipboard().setText(self.report_md)
            self.statusBar().showMessage("Report copied to clipboard.")

    def export_report(self) -> None:
        if self.result is None and not self.report_md:
            return
        stem = self.current_file.stem if self.current_file else "log"
        default = f"{stem}-report-{datetime.now():%Y%m%d-%H%M}.md"
        start = str((self.current_file.parent if self.current_file else Path.home()) / default)
        path, _ = QFileDialog.getSaveFileName(self, "Export report", start, "Markdown (*.md);;Text (*.txt)")
        if not path:
            return
        source = self.current_file.name if self.current_file else "pasted text"
        body = [f"# Log analysis: {source}", "", f"Generated {datetime.now():%Y-%m-%d %H:%M} by {APP_NAME} {__version__}", ""]
        if self.result is not None:
            body += ["## Parsed summary", "", "```", summary_text(self.result), "```", ""]
        if self.report_md:
            body += ["## AI report", "", self.report_md, ""]
        try:
            Path(path).write_text("\n".join(body), encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, APP_NAME, f"Cannot save {path}:\n{exc}")
            return
        self.statusBar().showMessage(f"Report saved to {path}")

    def clear_all(self) -> None:
        self.log_edit.clear()
        self.events_table.setRowCount(0)
        self.summary_view.clear()
        self.report_view.clear()
        self.result = None
        self.lines = []
        self.report_raw = self.report_md = ""
        self.current_file = None
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        self._update_buttons()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._closing = True
        self._save_settings()
        for worker in (self.ai_worker, self.model_worker):
            if worker is not None and worker.isRunning():
                if isinstance(worker, AIWorker):
                    worker.stop()
                if not worker.wait(3000):
                    # Blocked in a network read: end the thread so the app can exit cleanly.
                    worker.terminate()
                    worker.wait(1000)
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    window = MainWindow()
    window.show()
    if len(sys.argv) > 1:
        window.load_file(Path(sys.argv[1]))
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
