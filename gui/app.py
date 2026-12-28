"""PySide6 desktop dashboard for the mini_IDS command-line engine."""

from __future__ import annotations

import csv
import sys
import time
from pathlib import Path

from PySide6.QtCharts import QAreaSeries, QChart, QChartView, QLineSeries, QPieSeries, QValueAxis
from PySide6.QtCore import QMargins, Qt, QThread, Signal
from PySide6.QtGui import QColor, QCursor, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from parser import EngineWorker, format_relative_timestamp, locate_binary, parse_line
from styles import APP_STYLE


SEVERITY_COLORS = {
    "CRITICAL": "#EF4444",
    "HIGH": "#F59E0B",
    "MEDIUM": "#06B6D4",
    "LOW": "#64748B",
}
NAVIGATION = ("Overview", "Alerts", "Port Scans", "Rules", "Engine Internals")
ALERT_COLUMNS = ("Time", "Severity", "Type", "Source IP", "Dest IP", "Proto", "Rule / Detail")


class SortItem(QTableWidgetItem):
    def __lt__(self, other: QTableWidgetItem) -> bool:
        left = self.data(Qt.ItemDataRole.UserRole)
        right = other.data(Qt.ItemDataRole.UserRole)
        if left is not None and right is not None:
            try:
                return left < right
            except TypeError:
                pass
        return super().__lt__(other)


class EngineThread(QThread):
    output_line = Signal(str)
    scan_completed = Signal(int, str, float)

    def __init__(self, binary: str, pcap: str, rules: str):
        super().__init__()
        self.binary = binary
        self.pcap = pcap
        self.rules = rules

    def run(self) -> None:
        started_at = time.perf_counter()
        try:
            code, error = EngineWorker.run(
                self.binary,
                self.pcap,
                self.rules,
                self.output_line.emit,
            )
        except OSError as error:
            code, error = -1, str(error)
        self.scan_completed.emit(code, error, time.perf_counter() - started_at)


class FilePicker(QWidget):
    def __init__(self, label: str, button_text: str, parent: QWidget | None = None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(7)
        self.caption = QLabel(label)
        self.caption.setObjectName("eyebrow")
        self.path_label = QLabel("Not selected")
        self.path_label.setObjectName("mono")
        self.path_label.setMinimumWidth(72)
        self.path_label.setMaximumWidth(185)
        self.path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.browse_button = QPushButton(button_text)
        self.browse_button.setObjectName("quietButton")
        layout.addWidget(self.caption)
        layout.addWidget(self.path_label, 1)
        layout.addWidget(self.browse_button)

    def set_path(self, path: str) -> None:
        self.path_label.setText(Path(path).name if path else "Not selected")
        self.path_label.setToolTip(path)


class Dashboard(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("mini_IDS | Security Operations")
        self.resize(1440, 900)
        self.setMinimumSize(1280, 720)
        self.setStyleSheet(APP_STYLE)

        self.binary_path = locate_binary()
        self.pcap_path = ""
        self.rules_path = ""
        self.worker: EngineThread | None = None
        self.alerts: list[dict[str, str]] = []
        self.timeline: list[dict[str, str]] = []
        self.top_ips: list[dict[str, str]] = []
        self.engine: dict[str, str] = {}
        self.summary: dict[str, str] = {}
        self.rule_lines: list[str] = []
        self.severity_filter = "ALL"
        self.origin_us = 0

        self._build_shell()
        self._build_pages()
        self._connect_controls()
        self._set_navigation(0)
        if not self.binary_path:
            self.statusBar().showMessage(
                "Engine not found — locate mini_ids.exe with the Engine button."
            )
            self.engine_status.setText("Engine: not found")
        else:
            self.engine_status.setText("Engine: ready")

    def _build_shell(self) -> None:
        root = QWidget()
        root.setObjectName("root")
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(205)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(16, 22, 14, 16)
        side_layout.setSpacing(8)

        brand = QLabel("mini_IDS")
        brand.setObjectName("brand")
        caption = QLabel("SECURITY OPERATIONS")
        caption.setObjectName("eyebrow")
        side_layout.addWidget(brand)
        side_layout.addWidget(caption)
        side_layout.addSpacing(22)

        self.nav_buttons: list[QPushButton] = []
        for name in NAVIGATION:
            button = QPushButton(name)
            button.setProperty("active", False)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.nav_buttons.append(button)
            side_layout.addWidget(button)
        side_layout.addStretch(1)

        engine_label = QLabel("ENGINE")
        engine_label.setObjectName("eyebrow")
        engine_name = QLabel("Engine: C++17 Core")
        engine_name.setObjectName("mono")
        engine_name.setStyleSheet("font-size: 11px;")
        self.engine_status = QLabel()
        self.engine_status.setObjectName("muted")
        self.engine_status.setWordWrap(True)
        self.engine_status.setStyleSheet("font-size: 11px;")
        side_layout.addWidget(engine_label)
        side_layout.addWidget(engine_name)
        side_layout.addWidget(self.engine_status)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(18, 14, 18, 8)
        content_layout.setSpacing(12)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        self.pcap_picker = FilePicker("PCAP", "Browse")
        self.rules_picker = FilePicker("RULES", "Browse")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search alerts…")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(150)
        self.search.setMaximumWidth(240)
        self.engine_button = QPushButton("Engine…")
        self.engine_button.setObjectName("quietButton")
        self.run_button = QPushButton("Run Scan")
        self.run_button.setObjectName("runButton")
        self.elapsed_label = QLabel("")
        self.elapsed_label.setObjectName("mono")
        self.elapsed_label.setStyleSheet("color: #94A3B8; font-size: 11px;")
        self.elapsed_label.hide()
        toolbar.addWidget(self.pcap_picker, 1)
        toolbar.addWidget(self.rules_picker, 1)
        toolbar.addWidget(self.search)
        toolbar.addWidget(self.elapsed_label)
        toolbar.addWidget(self.engine_button)
        toolbar.addWidget(self.run_button)

        self.pages = QStackedWidget()
        content_layout.addLayout(toolbar)
        content_layout.addWidget(self.pages, 1)

        outer.addWidget(sidebar)
        outer.addWidget(content, 1)
        self.setCentralWidget(root)
        self.statusBar().showMessage("Ready")

    def _build_pages(self) -> None:
        self.overview_page = self._page()
        self.alerts_page = self._page()
        self.scans_page = self._page()
        self.rules_page = self._page()
        self.internals_page = self._page()

        self._build_overview()
        self._build_alerts_page()
        self._build_scans_page()
        self._build_rules_page()
        self._build_internals_page()

        for page in (
            self.overview_page,
            self.alerts_page,
            self.scans_page,
            self.rules_page,
            self.internals_page,
        ):
            self.pages.addWidget(page)

    @staticmethod
    def _page() -> QWidget:
        page = QWidget()
        page.setObjectName("page")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        return page

    @staticmethod
    def _card(title: str | None = None) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)
        if title:
            heading = QLabel(title)
            heading.setObjectName("cardTitle")
            layout.addWidget(heading)
        return card, layout

    def _build_overview(self) -> None:
        layout = self.overview_page.layout()
        title = QLabel("Security Overview")
        title.setObjectName("pageTitle")
        layout.addWidget(title)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.kpis: dict[str, tuple[QLabel, QLabel]] = {}
        kpi_specs = (
            ("PACKETS PROCESSED", "packets", "#06B6D4"),
            ("TOTAL ALERTS", "alerts", "#EF4444"),
            ("PORT SCANS", "scans", "#F59E0B"),
            ("TOP SRC IP", "top_ip", "#10B981"),
        )
        for caption, key, accent in kpi_specs:
            card = QFrame()
            card.setObjectName("card")
            card_layout = QHBoxLayout(card)
            card_layout.setContentsMargins(0, 0, 12, 0)
            card_layout.setSpacing(0)
            bar = QFrame()
            bar.setFixedWidth(3)
            bar.setStyleSheet(f"background: {accent}; border: none;")
            body = QVBoxLayout()
            body.setContentsMargins(12, 10, 0, 10)
            body.setSpacing(4)
            label = QLabel(caption)
            label.setObjectName("eyebrow")
            value = QLabel("—")
            value.setObjectName("metric")
            sublabel = QLabel("Awaiting scan")
            sublabel.setObjectName("muted")
            sublabel.setStyleSheet("font-size: 11px;")
            body.addWidget(label)
            body.addWidget(value)
            body.addWidget(sublabel)
            card_layout.addWidget(bar)
            card_layout.addLayout(body, 1)
            kpi_row.addWidget(card, 1)
            self.kpis[key] = (value, sublabel)
        layout.addLayout(kpi_row)

        chart_row = QHBoxLayout()
        chart_row.setSpacing(10)
        timeline_card, timeline_layout = self._card("Traffic & Alert Timeline")
        self.timeline_chart_view = QChartView()
        self.timeline_chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.timeline_chart_view.setFrameShape(QFrame.Shape.NoFrame)
        self.timeline_chart_view.setBackgroundBrush(QColor("#111827"))
        self.timeline_chart_view.setStyleSheet("background: transparent; border: none;")
        self.timeline_chart_view.hide()
        self.timeline_empty = QLabel("No timeline data")
        self.timeline_empty.setObjectName("muted")
        self.timeline_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        timeline_layout.addWidget(self.timeline_chart_view, 1)
        timeline_layout.addWidget(self.timeline_empty, 1)
        chart_row.addWidget(timeline_card, 3)

        severity_card, severity_layout = self._card("Alerts by Severity")
        self.severity_chart_view = QChartView()
        self.severity_chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.severity_chart_view.setFrameShape(QFrame.Shape.NoFrame)
        self.severity_chart_view.setBackgroundBrush(QColor("#111827"))
        self.severity_chart_view.setStyleSheet("background: transparent; border: none;")
        self.severity_chart_view.hide()
        self.severity_empty = QLabel("No Alerts")
        self.severity_empty.setObjectName("muted")
        self.severity_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        severity_layout.addWidget(self.severity_chart_view, 1)
        severity_layout.addWidget(self.severity_empty, 1)
        chart_row.addWidget(severity_card, 2)
        layout.addLayout(chart_row, 2)

        table_card, table_layout = self._card()
        heading = QHBoxLayout()
        table_title = QLabel("Security Alerts")
        table_title.setObjectName("cardTitle")
        heading.addWidget(table_title)
        heading.addStretch(1)
        self.export_button = QPushButton("Export CSV")
        self.export_button.setObjectName("quietButton")
        self.clear_button = QPushButton("Clear")
        self.clear_button.setObjectName("quietButton")
        heading.addWidget(self.export_button)
        heading.addWidget(self.clear_button)
        table_layout.addLayout(heading)
        self.overview_table = self._alert_table()
        table_layout.addWidget(self.overview_table, 1)
        layout.addWidget(table_card, 3)

    def _build_alerts_page(self) -> None:
        layout = self.alerts_page.layout()
        title = QLabel("Security Alerts")
        title.setObjectName("pageTitle")
        layout.addWidget(title)

        card, card_layout = self._card()
        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Severity"))
        self.severity_buttons: dict[str, QPushButton] = {}
        for severity in ("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"):
            button = QPushButton(severity)
            button.setObjectName("quietButton")
            button.setProperty("active", severity == "ALL")
            self.severity_buttons[severity] = button
            filter_row.addWidget(button)
        filter_row.addStretch(1)
        card_layout.addLayout(filter_row)
        self.alerts_table = self._alert_table()
        card_layout.addWidget(self.alerts_table, 1)
        self.alert_detail = QLabel("Select an alert to inspect its details.")
        self.alert_detail.setObjectName("mono")
        self.alert_detail.setWordWrap(True)
        self.alert_detail.setMinimumHeight(42)
        card_layout.addWidget(self.alert_detail)
        layout.addWidget(card, 1)

    def _build_scans_page(self) -> None:
        layout = self.scans_page.layout()
        title = QLabel("Port Scan Activity")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        row = QHBoxLayout()
        row.setSpacing(10)

        scans_card, scans_layout = self._card("Port Scan Alerts")
        self.scans_table = self._alert_table()
        scans_layout.addWidget(self.scans_table, 1)
        row.addWidget(scans_card, 3)

        ips_card, ips_layout = self._card("Top Source IPs")
        self.top_ip_table = QTableWidget(0, 2)
        self.top_ip_table.setHorizontalHeaderLabels(("Source IP", "Alerts"))
        self.top_ip_table.verticalHeader().setVisible(False)
        self.top_ip_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.top_ip_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self.top_ip_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.top_ip_table.setAlternatingRowColors(True)
        ips_layout.addWidget(self.top_ip_table, 1)
        row.addWidget(ips_card, 1)
        layout.addLayout(row, 1)

    def _build_rules_page(self) -> None:
        layout = self.rules_page.layout()
        title = QLabel("Signature Rules")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        card, card_layout = self._card()
        header = QHBoxLayout()
        self.rules_file_label = QLabel("No rules file selected")
        self.rules_file_label.setObjectName("mono")
        self.rules_count_label = QLabel("0 active rules")
        self.rules_count_label.setObjectName("muted")
        header.addWidget(self.rules_file_label, 1)
        header.addWidget(self.rules_count_label)
        card_layout.addLayout(header)
        self.rules_viewer = QPlainTextEdit()
        self.rules_viewer.setReadOnly(True)
        self.rules_viewer.setPlaceholderText("Choose a rules file to view its active signatures.")
        self.rules_viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.rules_viewer.setStyleSheet(
            'font-family: "Cascadia Mono", "Consolas", monospace;'
        )
        card_layout.addWidget(self.rules_viewer, 1)
        layout.addWidget(card, 1)

    def _build_internals_page(self) -> None:
        layout = self.internals_page.layout()
        title = QLabel("Engine Internals")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.internal_values: dict[str, QLabel] = {}
        self.load_bar = QProgressBar()
        self.load_bar.setRange(0, 100)
        self.load_bar.setValue(0)

        specs = (
            ("Active Flows", "active_flows"),
            ("Expired Flows", "expired_flows"),
            ("Hash Table Buckets", "buckets"),
            ("Load Factor", "load"),
            ("Idle Expiry Heap Size", "heap"),
            ("Rules Loaded", "rules"),
            ("Aho-Corasick States", "ac_states"),
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)
        for index, (caption, key) in enumerate(specs):
            card, card_layout = self._card()
            label = QLabel(caption.upper())
            label.setObjectName("eyebrow")
            value = QLabel("—")
            value.setObjectName("metric")
            value.setToolTip("Awaiting telemetry from the C++ engine.")
            card_layout.addWidget(label)
            card_layout.addWidget(value)
            if key == "load":
                card_layout.addWidget(self.load_bar)
            if key == "heap":
                note = QLabel("Stale lazy-deletion entries: heap − active flows")
                note.setObjectName("muted")
                note.setStyleSheet("font-size: 11px;")
                card_layout.addWidget(note)
            grid.addWidget(card, index // 3, index % 3)
            self.internal_values[key] = value
        layout.addLayout(grid)
        layout.addStretch(1)

    @staticmethod
    def _alert_table() -> QTableWidget:
        table = QTableWidget(0, len(ALERT_COLUMNS))
        table.setHorizontalHeaderLabels(ALERT_COLUMNS)
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setSortingEnabled(True)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(34)
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        return table

    def _connect_controls(self) -> None:
        for index, button in enumerate(self.nav_buttons):
            button.clicked.connect(lambda checked=False, page=index: self._set_navigation(page))
        self.pcap_picker.browse_button.clicked.connect(self._choose_pcap)
        self.rules_picker.browse_button.clicked.connect(self._choose_rules)
        self.engine_button.clicked.connect(self._choose_engine)
        self.run_button.clicked.connect(self._run_scan)
        self.search.textChanged.connect(self._apply_filters)
        self.export_button.clicked.connect(self._export_csv)
        self.clear_button.clicked.connect(self._clear_alert_views)
        for severity, button in self.severity_buttons.items():
            button.clicked.connect(
                lambda checked=False, selected=severity: self._set_severity_filter(selected)
            )
        self.alerts_table.itemSelectionChanged.connect(self._show_alert_detail)

    def _set_navigation(self, page: int) -> None:
        self.pages.setCurrentIndex(page)
        for index, button in enumerate(self.nav_buttons):
            button.setProperty("active", index == page)
            button.style().unpolish(button)
            button.style().polish(button)

    def _choose_pcap(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select packet capture", "", "Packet captures (*.pcap *.cap);;All files (*)"
        )
        if path:
            self.pcap_path = path
            self.pcap_picker.set_path(path)

    def _choose_rules(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select rules file", "", "Text files (*.txt *.rules);;All files (*)"
        )
        if path:
            self.rules_path = path
            self.rules_picker.set_path(path)
            self._load_rules_view(path)

    def _choose_engine(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Locate mini_ids.exe", "", "mini_IDS executable (mini_ids.exe);;Executables (*.exe)"
        )
        if path:
            self.binary_path = path
            self.engine_status.setText("Engine: ready")
            self.statusBar().showMessage(f"Engine selected: {path}", 5000)

    def _load_rules_view(self, path: str) -> None:
        try:
            content = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            self.rules_viewer.clear()
            self.rules_count_label.setText("Unable to read rules")
            self.statusBar().showMessage(f"Could not read rules file: {error}")
            return
        self.rule_lines = [
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.rules_file_label.setText(Path(path).name)
        self.rules_file_label.setToolTip(path)
        self.rules_count_label.setText(
            f"{len(self.rule_lines)} active rule{'s' if len(self.rule_lines) != 1 else ''}"
        )
        self.rules_viewer.setPlainText("\n".join(self.rule_lines))

    def _run_scan(self) -> None:
        if not self.binary_path or not Path(self.binary_path).is_file():
            self.engine_status.setText("Engine: not found")
            self.statusBar().showMessage("Locate mini_ids.exe before running a scan.")
            QMessageBox.warning(
                self,
                "Engine not found",
                "mini_ids.exe was not found. Use the Engine… button to locate it.",
            )
            return
        if not self.pcap_path or not self.rules_path:
            self.statusBar().showMessage("Select both a PCAP capture and a rules file.")
            return
        if self.worker is not None and self.worker.isRunning():
            return

        self.alerts.clear()
        self.timeline.clear()
        self.top_ips.clear()
        self.engine.clear()
        self.summary.clear()
        self.origin_us = 0
        self._refresh_views()
        self.elapsed_label.hide()
        self.run_button.setEnabled(False)
        self.statusBar().showMessage("Scanning…")
        self.engine_status.setText("Engine: scanning")

        worker = EngineThread(self.binary_path, self.pcap_path, self.rules_path)
        worker.output_line.connect(self._handle_output_line)
        worker.scan_completed.connect(self._scan_completed)
        worker.finished.connect(self._thread_finished)
        self.worker = worker
        worker.start()

    def _handle_output_line(self, line: str) -> None:
        parsed = parse_line(line)
        if parsed is None:
            return
        kind, record = parsed
        if kind == "ALERT":
            self.alerts.append(record)
        elif kind == "TIMELINE":
            self.timeline.append(record)
        elif kind == "TOP_IP":
            self.top_ips.append(record)
        elif kind == "ENGINE":
            self.engine = record
        elif kind == "SUMMARY":
            self.summary = record

    def _scan_completed(self, code: int, error: str, elapsed: float) -> None:
        self.run_button.setEnabled(True)
        self.elapsed_label.setText(f"{elapsed:.2f}s")
        self.elapsed_label.show()
        self.engine_status.setText("Engine: ready" if code == 0 else "Engine: error")
        self._refresh_views()
        if code != 0:
            message = error or f"mini_ids.exe exited with code {code}."
            self.statusBar().showMessage(f"Scan failed · {message}")
            QMessageBox.critical(self, "Scan failed", message)
            return
        packets = self.summary.get("packets", "0")
        total_alerts = self.summary.get("total", "0")
        self.statusBar().showMessage(
            f"Scan complete · {packets} packets · {total_alerts} alerts"
        )

    def _thread_finished(self) -> None:
        self.worker = None

    def _refresh_views(self) -> None:
        timestamps = []
        for record in self.timeline:
            try:
                timestamps.append(int(record["bin"]))
            except (KeyError, ValueError):
                continue
        for record in self.alerts:
            try:
                timestamps.append(int(record["ts"]))
            except (KeyError, ValueError):
                continue
        self.origin_us = min(timestamps) if timestamps else 0

        packets = self.summary.get("packets", "—")
        total = self.summary.get("total", "—")
        scans = self.summary.get("scan", "—")
        signatures = self.summary.get("sig", "—")
        self.kpis["packets"][0].setText(packets)
        self.kpis["alerts"][0].setText(total)
        self.kpis["scans"][0].setText(scans)
        top_ip = self.summary.get("top_ip", "None")
        if not self.summary:
            for key in ("packets", "alerts", "scans", "top_ip"):
                self.kpis[key][1].setText("Awaiting scan")
            self.kpis["top_ip"][0].setText("—")
        else:
            sig_word = "signature" if signatures == "1" else "signatures"
            scan_word = "port scan" if scans == "1" else "port scans"
            self.kpis["packets"][1].setText("Valid IPv4 TCP/UDP parsed")
            self.kpis["alerts"][1].setText(
                f"{signatures} {sig_word} · {scans} {scan_word}"
            )
            self.kpis["scans"][1].setText("Threshold: 20 ports / 5s")
            if top_ip.lower() == "none":
                self.kpis["top_ip"][0].setText("None")
                self.kpis["top_ip"][1].setText("No alerting source")
            else:
                count_str = self.summary.get("top_ip_count", "0")
                alert_word = "alert" if count_str == "1" else "alerts"
                self.kpis["top_ip"][0].setText(top_ip)
                self.kpis["top_ip"][1].setText(f"{count_str} {alert_word}")

        self._populate_alert_table(self.overview_table, self.alerts)
        self._populate_alert_table(self.alerts_table, self.alerts)
        scan_alerts = [alert for alert in self.alerts if alert.get("type") == "PORT_SCAN"]
        self._populate_alert_table(self.scans_table, scan_alerts)
        self._populate_top_ips()
        self._update_timeline_chart()
        self._update_severity_chart()
        self._update_engine_metrics()
        self._apply_filters()

    def _populate_alert_table(
        self, table: QTableWidget, records: list[dict[str, str]]
    ) -> None:
        table.setSortingEnabled(False)
        table.setRowCount(0)
        for record in records:
            try:
                timestamp = int(record["ts"])
            except (KeyError, ValueError):
                continue
            row = table.rowCount()
            table.insertRow(row)
            display_time = format_relative_timestamp(timestamp, self.origin_us)
            values = (
                display_time,
                record.get("sev", ""),
                record.get("type", ""),
                record.get("src", ""),
                record.get("dst", ""),
                self._protocol_name(record.get("proto", "")),
                record.get("detail", ""),
            )
            for column, text in enumerate(values):
                item = SortItem(text)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, timestamp)
                    item.setToolTip(f"Raw timestamp: {timestamp} µs")
                elif column == 1:
                    severity = record.get("sev", "")
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(severity, -1),
                    )
                elif column in (3, 4, 5):
                    item.setData(Qt.ItemDataRole.UserRole, text)
                item.setToolTip(
                    item.toolTip()
                    or (f"Raw timestamp: {timestamp} µs\n{text}" if column in (0, 6) else text)
                )
                table.setItem(row, column, item)
            severity_label = QLabel(record.get("sev", ""))
            severity_label.setProperty("severity", record.get("sev", "LOW"))
            severity_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            severity_label.setStyleSheet("border-radius: 8px; padding: 2px 6px; font-size: 10px;")
            table.setCellWidget(row, 1, severity_label)
            table.item(row, 0).setData(Qt.ItemDataRole.UserRole + 1, record)
        table.setSortingEnabled(True)

    @staticmethod
    def _protocol_name(value: str) -> str:
        return {"6": "TCP", "17": "UDP"}.get(value, value)

    def _populate_top_ips(self) -> None:
        self.top_ip_table.setRowCount(0)
        for record in self.top_ips:
            row = self.top_ip_table.rowCount()
            self.top_ip_table.insertRow(row)
            ip = QTableWidgetItem(record.get("ip", ""))
            ip.setFont(self._monospace_font())
            count = SortItem(record.get("count", ""))
            try:
                count.setData(Qt.ItemDataRole.UserRole, int(record.get("count", "0")))
            except ValueError:
                pass
            self.top_ip_table.setItem(row, 0, ip)
            self.top_ip_table.setItem(row, 1, count)

    @staticmethod
    def _monospace_font():
        from PySide6.QtGui import QFont

        return QFont("Cascadia Mono, Consolas", 9)

    def _update_timeline_chart(self) -> None:
        bins: list[tuple[int, int, int]] = []
        for record in self.timeline:
            try:
                bins.append((int(record["bin"]), int(record["packets"]), int(record["alerts"])))
            except (KeyError, ValueError):
                continue
        chart = QChart()
        if not bins:
            prev_chart = self.timeline_chart_view.chart()
            self.timeline_chart_view.setChart(chart)
            if prev_chart is not None and prev_chart is not chart:
                prev_chart.deleteLater()
            self._timeline_chart_objects = (chart,)
            self.timeline_chart_view.hide()
            self.timeline_empty.show()
            return
        bins.sort(key=lambda item: item[0])

        upper = QLineSeries()
        lower = QLineSeries()
        alerts_line = QLineSeries()
        alerts_line.setName("Alerts")
        alerts_line.setPen(QPen(QColor("#EF4444"), 2))
        alerts_line.setPointsVisible(True)
        for raw_timestamp, packet_count, alert_count in bins:
            x_value = (raw_timestamp - self.origin_us) / 1_000_000
            upper.append(x_value, packet_count)
            lower.append(x_value, 0)
            alerts_line.append(x_value, alert_count)
        area = QAreaSeries(upper, lower)
        area.setName("Packets")
        area.setPen(QPen(QColor("#06B6D4"), 2))
        area.setBrush(QColor(6, 182, 212, 55))
        chart.addSeries(area)
        chart.addSeries(alerts_line)
        chart.setBackgroundVisible(False)
        chart.setPlotAreaBackgroundVisible(False)
        chart.setMargins(QMargins(8, 4, 8, 4))

        x_axis = QValueAxis()
        y_axis = QValueAxis()
        x_axis.setTitleText("Time")
        y_axis.setLabelFormat("%d")
        y_axis.setTitleText("Count")
        x_values = [(item[0] - self.origin_us) / 1_000_000 for item in bins]
        x_min, x_max = min(x_values), max(x_values)
        if x_min == x_max:
            x_axis.setRange(x_min - 0.5, x_max + 0.5)
            x_axis.setLabelFormat("%.1fs")
        else:
            x_axis.setRange(x_min, x_max)
            x_axis.setLabelFormat("%.0fs")
        max_y = max(max(item[1], item[2]) for item in bins)
        y_axis.setRange(0, max(2, int(max_y * 1.15) + 1))
        for axis in (x_axis, y_axis):
            axis.setLabelsColor(QColor("#94A3B8"))
            axis.setLinePenColor(QColor("#334155"))
            axis.setGridLineColor(QColor("#263449"))
            axis.setTitleBrush(QColor("#94A3B8"))
        chart.addAxis(x_axis, Qt.AlignmentFlag.AlignBottom)
        chart.addAxis(y_axis, Qt.AlignmentFlag.AlignLeft)
        area.attachAxis(x_axis)
        area.attachAxis(y_axis)
        alerts_line.attachAxis(x_axis)
        alerts_line.attachAxis(y_axis)

        def show_raw_timestamp(point, visible: bool) -> None:
            if not visible:
                return
            nearest = min(
                bins,
                key=lambda item: abs(
                    (item[0] - self.origin_us) / 1_000_000 - point.x()
                ),
            )
            QToolTip.showText(
                QCursor.pos(),
                f"Raw timestamp: {nearest[0]} µs\n"
                f"Packets: {nearest[1]} · Alerts: {nearest[2]}",
                self.timeline_chart_view,
            )

        self._timeline_hover_handler = show_raw_timestamp
        area.hovered.connect(show_raw_timestamp)
        alerts_line.hovered.connect(show_raw_timestamp)
        prev_chart = self.timeline_chart_view.chart()
        self.timeline_chart_view.setChart(chart)
        if prev_chart is not None and prev_chart is not chart:
            prev_chart.deleteLater()
        self._timeline_chart_objects = (
            chart,
            upper,
            lower,
            area,
            alerts_line,
            x_axis,
            y_axis,
        )
        chart.legend().setVisible(True)
        chart.legend().setAlignment(Qt.AlignmentFlag.AlignBottom)
        chart.legend().setLabelColor(QColor("#CBD5E1"))
        self.timeline_empty.hide()
        self.timeline_chart_view.show()


    def _update_severity_chart(self) -> None:
        counts = []
        for key, label, color in (
            ("crit", "Critical", "#EF4444"),
            ("high", "High", "#F59E0B"),
            ("med", "Medium", "#06B6D4"),
            ("low", "Low", "#64748B"),
        ):
            try:
                count = int(self.summary.get(key, "0"))
            except ValueError:
                count = 0
            if count > 0:
                counts.append((label, count, color))
        chart = QChart()
        chart.setBackgroundVisible(False)
        chart.setPlotAreaBackgroundVisible(False)
        chart.setTitleBrush(QColor("#CBD5E1"))
        chart.setMargins(QMargins(8, 4, 8, 4))
        prev_chart = self.severity_chart_view.chart()
        self.severity_chart_view.setChart(chart)
        if prev_chart is not None and prev_chart is not chart:
            prev_chart.deleteLater()
        if not counts:
            self._severity_chart_objects = (chart,)
            self.severity_chart_view.hide()
            self.severity_empty.show()
            return
        self.severity_chart_view.show()
        self.severity_empty.hide()
        series = QPieSeries()
        series.setHoleSize(0.58)
        pie_slices = []
        for label, count, color in counts:
            pie_slice = series.append(f"{label} ({count})", count)
            pie_slice.setColor(QColor(color))
            pie_slice.setLabelVisible(False)
            pie_slices.append(pie_slice)
        chart.addSeries(series)
        chart.legend().setVisible(True)
        chart.legend().setAlignment(Qt.AlignmentFlag.AlignBottom)
        chart.legend().setLabelColor(QColor("#CBD5E1"))
        self._severity_chart_objects = (chart, series, *pie_slices)

    def _update_engine_metrics(self) -> None:
        values = {
            "active_flows": self.engine.get("active_flows", "—"),
            "expired_flows": self.engine.get("expired_flows", "—"),
            "buckets": self.engine.get("buckets", "—"),
            "load": self.engine.get("load", "—"),
            "heap": self.engine.get("heap", "—"),
            "rules": self.engine.get("rules", "—"),
        }
        for key, value in values.items():
            self.internal_values[key].setText(value)
        try:
            load = float(self.engine["load"])
            self.load_bar.setValue(max(0, min(100, round(load / 0.75 * 100))))
            self.load_bar.setFormat(f"{load:.2f} / 0.75 rehash threshold")
            self.internal_values["load"].setText(f"{load:.2f}")
        except (KeyError, ValueError):
            self.load_bar.setValue(0)
            self.load_bar.setFormat("Awaiting telemetry")
        try:
            active = int(self.engine["active_flows"])
            heap = int(self.engine["heap"])
            stale = max(0, heap - active)
            self.internal_values["heap"].setToolTip(
                f"{stale} stale lazy-deletion entr{'y' if stale == 1 else 'ies'}"
            )
        except (KeyError, ValueError):
            self.internal_values["heap"].setToolTip("Awaiting telemetry from the C++ engine.")
        ac_states = self.engine.get("ac_states", "")
        self.internal_values["ac_states"].setText(
            "N/A (no getter)" if ac_states == "0" else (ac_states or "—")
        )

    def _apply_filters(self, _text: str = "") -> None:
        query = self.search.text().strip().casefold()
        for table in (self.overview_table, self.alerts_table, self.scans_table):
            for row in range(table.rowCount()):
                parts = [
                    table.item(row, column).text()
                    for column in range(table.columnCount())
                    if table.item(row, column) is not None
                ]
                severity = table.item(row, 1).text() if table.item(row, 1) else ""
                visible = query in " ".join(parts).casefold()
                if table is self.alerts_table and self.severity_filter != "ALL":
                    visible = visible and severity == self.severity_filter
                table.setRowHidden(row, not visible)

    def _set_severity_filter(self, severity: str) -> None:
        self.severity_filter = severity
        for key, button in self.severity_buttons.items():
            button.setProperty("active", key == severity)
            button.style().unpolish(button)
            button.style().polish(button)
        self._apply_filters()

    def _show_alert_detail(self) -> None:
        row = self.alerts_table.currentRow()
        if row < 0:
            self.alert_detail.setText("Select an alert to inspect its details.")
            return
        time_item = self.alerts_table.item(row, 0)
        record = time_item.data(Qt.ItemDataRole.UserRole + 1) if time_item else None
        if not record:
            return
        self.alert_detail.setText(
            f"{record.get('sev', '')} · {record.get('type', '')} · "
            f"{record.get('src', '')}:{record.get('sport', '')} → "
            f"{record.get('dst', '')}:{record.get('dport', '')} · "
            f"protocol {self._protocol_name(record.get('proto', ''))} · "
            f"raw timestamp {record.get('ts', '')} µs\n{record.get('detail', '')}"
        )

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export alerts", "mini_ids_alerts.csv", "CSV files (*.csv)"
        )
        if not path:
            return
        columns = ("ts", "sev", "type", "src", "dst", "sport", "dport", "proto", "detail")
        try:
            with open(path, "w", newline="", encoding="utf-8") as csv_file:
                writer = csv.DictWriter(csv_file, fieldnames=columns)
                writer.writeheader()
                writer.writerows({key: alert.get(key, "") for key in columns} for alert in self.alerts)
        except OSError as error:
            QMessageBox.critical(self, "Export failed", str(error))
            return
        self.statusBar().showMessage(f"Exported {len(self.alerts)} alerts to {path}", 5000)

    def _clear_alert_views(self) -> None:
        for table in (self.overview_table, self.alerts_table, self.scans_table):
            table.setRowCount(0)
        self.search.clear()
        self.alert_detail.setText("Alert rows cleared from the dashboard view.")


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("mini_IDS SOC")
    window = Dashboard()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
