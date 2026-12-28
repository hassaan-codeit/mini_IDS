"""Dark SOC-console palette and Qt stylesheet."""

APP_STYLE = """
* {
    font-family: "Segoe UI", "Arial", sans-serif;
    color: #E2E8F0;
}
QMainWindow, QWidget#root, QWidget#page, QDialog {
    background: #0B1120;
}
QWidget#sidebar {
    background: #0D1525;
    border-right: 1px solid #1F2937;
}
QLabel#brand {
    color: #F8FAFC;
    font-size: 18px;
    font-weight: 700;
}
QLabel#eyebrow, QLabel.muted, QLabel#muted {
    color: #94A3B8;
}
QLabel#eyebrow {
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1px;
}
QLabel#pageTitle {
    color: #F8FAFC;
    font-size: 21px;
    font-weight: 700;
}
QLabel#cardTitle {
    color: #CBD5E1;
    font-size: 13px;
    font-weight: 600;
}
QFrame#card, QWidget#card {
    background: #111827;
    border: 1px solid #1F2937;
    border-radius: 10px;
}
QPushButton {
    background: #172235;
    color: #CBD5E1;
    border: 1px solid #263449;
    border-radius: 7px;
    padding: 7px 12px;
}
QPushButton:hover {
    background: #1E2D43;
    border-color: #36516C;
}
QPushButton:disabled {
    color: #64748B;
    background: #111827;
}
QPushButton[active="true"] {
    color: #67E8F9;
    background: #102B38;
    border: 1px solid #155E75;
    font-weight: 600;
}
QPushButton#runButton {
    color: #042F2E;
    background: #10B981;
    border: 1px solid #10B981;
    font-weight: 700;
    padding: 8px 16px;
}
QPushButton#runButton:hover {
    background: #34D399;
}
QPushButton#runButton:disabled {
    color: #64748B;
    background: #1F2937;
    border-color: #263449;
}
QPushButton#quietButton {
    background: transparent;
    border-color: #263449;
}
QLineEdit, QPlainTextEdit {
    background: #0B1120;
    border: 1px solid #263449;
    border-radius: 7px;
    padding: 7px 10px;
    selection-background-color: #155E75;
}
QLineEdit:focus, QPlainTextEdit:focus {
    border-color: #06B6D4;
}
QTableWidget {
    background: #111827;
    alternate-background-color: #131D2D;
    border: none;
    gridline-color: #1F2937;
    selection-background-color: #123447;
    selection-color: #F8FAFC;
}
QHeaderView::section {
    color: #94A3B8;
    background: #111827;
    border: none;
    border-bottom: 1px solid #263449;
    padding: 8px 7px;
    font-size: 10px;
    font-weight: 700;
}
QTableWidget::item {
    padding: 5px;
    border-bottom: 1px solid #1B2636;
}
QScrollBar:vertical {
    width: 8px;
    background: #0B1120;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 4px;
    min-height: 24px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
QProgressBar {
    background: #0B1120;
    border: 1px solid #263449;
    border-radius: 4px;
    text-align: center;
    color: #E2E8F0;
    height: 13px;
}
QProgressBar::chunk {
    background: #06B6D4;
    border-radius: 3px;
}
QStatusBar {
    background: #0D1525;
    color: #94A3B8;
    border-top: 1px solid #1F2937;
}
QLabel[severity="CRITICAL"] {
    color: #FEE2E2;
    background: #451A20;
    border: 1px solid #7F1D1D;
}
QLabel[severity="HIGH"] {
    color: #FEF3C7;
    background: #422D12;
    border: 1px solid #854D0E;
}
QLabel[severity="MEDIUM"] {
    color: #CFFAFE;
    background: #103541;
    border: 1px solid #155E75;
}
QLabel[severity="LOW"] {
    color: #CBD5E1;
    background: #263244;
    border: 1px solid #475569;
}
QLabel#metric {
    color: #F8FAFC;
    font-family: "Cascadia Mono", "Consolas", monospace;
    font-size: 23px;
    font-weight: 700;
}
QLabel#mono {
    font-family: "Cascadia Mono", "Consolas", monospace;
}
QLabel#connectionDot {
    color: #10B981;
}
QToolTip {
    color: #E2E8F0;
    background: #111827;
    border: 1px solid #334155;
    padding: 5px;
}
QTableCornerButton::section {
    background: #111827;
    border: none;
}
"""
