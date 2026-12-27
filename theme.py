"""ReconX dark cyber theme."""

BG = "#0b1018"
PANEL = "#111925"
PANEL_2 = "#172233"
BORDER = "#22324a"
TEXT = "#d7e1ee"
MUTED = "#7f8ea3"
ACCENT = "#14d3a8"
ACCENT_2 = "#3aa0ff"
DANGER = "#ff4d6d"

SEVERITY_COLORS = {"critical": "#ff2e63", "high": "#ff7a45", "medium": "#ffc53d", "low": "#40a9ff", "info": "#8c9bb0"}
NODE_COLORS = {"domain": "#14d3a8", "host": "#3aa0ff", "ip": "#b37feb", "service": "#ffc53d", "url": "#5cdbd3",
               "technology": "#ff85c0", "script": "#95de64", "asn": "#8c9bb0", "external": "#595959",
               "cve_set": "#ff4d6d"}

QSS = f"""
* {{ font-family: "Segoe UI", "Inter", "Ubuntu", "Cantarell", sans-serif; font-size: 10pt; color: {TEXT}; }}
QMainWindow, QWidget#root {{ background: {BG}; }}
QWidget {{ background: transparent; }}
QDialog, QMessageBox {{ background: {PANEL}; }}
QLabel#PageTitle {{ font-size: 18pt; font-weight: 600; color: #ffffff; }}
QLabel#PageSubtitle {{ color: {MUTED}; }}
QLabel#Brand {{ font-size: 17pt; font-weight: 800; color: {ACCENT}; letter-spacing: 2px; }}
QLabel#BrandSub {{ color: {MUTED}; font-size: 8pt; }}
QLabel#SectionTitle {{ font-size: 11pt; font-weight: 600; color: #ffffff; }}
QLabel#Muted {{ color: {MUTED}; }}
QFrame#Sidebar {{ background: {PANEL}; border-right: 1px solid {BORDER}; }}
QFrame#TopBar {{ background: {PANEL}; border-bottom: 1px solid {BORDER}; }}
QFrame#Card, QGroupBox {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 10px; }}
QGroupBox {{ margin-top: 16px; padding: 12px 10px 10px 10px; font-weight: 600; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 6px; color: {ACCENT}; }}
QListWidget#Nav {{ background: transparent; border: none; outline: 0; }}
QListWidget#Nav::item {{ padding: 9px 12px; margin: 1px 8px; border-radius: 7px; color: {MUTED}; }}
QListWidget#Nav::item:hover {{ background: {PANEL_2}; color: {TEXT}; }}
QListWidget#Nav::item:selected {{ background: #12332f; color: {ACCENT}; font-weight: 600; }}
QPushButton {{ background: {PANEL_2}; border: 1px solid {BORDER}; border-radius: 7px; padding: 7px 14px; }}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:pressed {{ background: #0f2a27; }}
QPushButton:disabled {{ color: #4d5b6e; border-color: #1a2534; }}
QPushButton#Primary {{ background: {ACCENT}; color: #04140f; font-weight: 700; border: none; }}
QPushButton#Primary:hover {{ background: #2ef0c3; }}
QPushButton#Primary:disabled {{ background: #1d4d43; color: #5c8079; }}
QPushButton#Danger {{ background: #3a1420; border-color: {DANGER}; color: #ffb3c1; }}
QPushButton#Danger:disabled {{ background: {PANEL_2}; border-color: {BORDER}; color: #4d5b6e; }}
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
    background: #0d1420; border: 1px solid {BORDER}; border-radius: 6px; padding: 5px 7px;
    selection-background-color: #1f5c52; }}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {ACCENT}; }}
QComboBox QAbstractItemView {{ background: {PANEL}; border: 1px solid {BORDER}; selection-background-color: #12332f; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QTableView, QTreeWidget, QListWidget {{ background: #0d1420; border: 1px solid {BORDER}; border-radius: 8px;
    gridline-color: #1a2638; alternate-background-color: #0f1724; selection-background-color: #163f39; }}
QHeaderView::section {{ background: {PANEL_2}; color: {MUTED}; border: none; border-right: 1px solid {BORDER};
    padding: 6px; font-weight: 600; }}
QTableView::item {{ padding: 3px; }}
QTabWidget::pane {{ border: 1px solid {BORDER}; border-radius: 8px; top: -1px; background: {PANEL}; }}
QTabBar::tab {{ background: transparent; padding: 8px 16px; color: {MUTED}; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {ACCENT}; border-bottom: 2px solid {ACCENT}; }}
QTabBar::tab:hover {{ color: {TEXT}; }}
QProgressBar {{ background: #0d1420; border: 1px solid {BORDER}; border-radius: 6px; text-align: center; height: 16px; }}
QProgressBar::chunk {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 {ACCENT}, stop:1 {ACCENT_2}); border-radius: 5px; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #263650; border-radius: 4px; min-height: 30px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #263650; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 15px; height: 15px; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border: 1px solid {ACCENT}; border-radius: 3px; }}
QCheckBox::indicator:unchecked {{ background: #0d1420; border: 1px solid {BORDER}; border-radius: 3px; }}
QSplitter::handle {{ background: {BORDER}; }}
QStatusBar {{ background: {PANEL}; color: {MUTED}; border-top: 1px solid {BORDER}; }}
QToolTip {{ background: {PANEL_2}; color: {TEXT}; border: 1px solid {ACCENT}; padding: 4px; }}
QScrollArea {{ border: none; }}
"""
