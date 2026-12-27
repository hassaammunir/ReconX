"""Reusable ReconX UI components: app state, page base, stat cards, data tables, custom-painted charts."""
from __future__ import annotations

import csv
import html
from typing import Any, Callable

from PySide6.QtCore import QObject, QRectF, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen, QStandardItem, QStandardItemModel, QTextCursor
from PySide6.QtWidgets import (QAbstractItemView, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QPlainTextEdit, QPushButton, QSizePolicy, QTableView, QTextBrowser, QVBoxLayout, QWidget)

from app.database.db import Database
from app.ui import theme


class AppState(QObject):
    """Global selection shared by every page."""

    project_changed = Signal(object)
    assessment_changed = Signal(object)
    data_changed = Signal()          # something new was written (assessment finished, report generated…)

    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        self.project_id: int | None = None
        self.assessment_id: int | None = None

    def set_project(self, pid: int | None):
        if pid != self.project_id:
            self.project_id = pid
            self.project_changed.emit(pid)

    def set_assessment(self, aid: int | None):
        if aid != self.assessment_id:
            self.assessment_id = aid
            self.assessment_changed.emit(aid)


class BasePage(QWidget):
    title = ""
    subtitle = ""

    def __init__(self, state: AppState, parent=None):
        super().__init__(parent)
        self.state = state
        self.db = state.db
        outer = QVBoxLayout(self)
        outer.setContentsMargins(26, 20, 26, 18)
        outer.setSpacing(12)
        head = QHBoxLayout()
        titles = QVBoxLayout()
        t = QLabel(self.title)
        t.setObjectName("PageTitle")
        s = QLabel(self.subtitle)
        s.setObjectName("PageSubtitle")
        s.setWordWrap(True)
        titles.addWidget(t)
        titles.addWidget(s)
        head.addLayout(titles, 1)
        self.header_actions = QHBoxLayout()
        head.addLayout(self.header_actions)
        outer.addLayout(head)
        self.body = QVBoxLayout()
        self.body.setSpacing(12)
        outer.addLayout(self.body, 1)
        state.assessment_changed.connect(lambda _: self.isVisible() and self.refresh())
        state.data_changed.connect(lambda: self.isVisible() and self.refresh())

    def add_action(self, text: str, slot: Callable, primary: bool = False) -> QPushButton:
        b = QPushButton(text)
        if primary:
            b.setObjectName("Primary")
        b.clicked.connect(slot)
        self.header_actions.addWidget(b)
        return b

    def showEvent(self, e):
        super().showEvent(e)
        self.refresh()

    def refresh(self):
        pass

    def need_assessment(self) -> int | None:
        return self.state.assessment_id


class Card(QFrame):
    def __init__(self, title: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(14, 12, 14, 12)
        if title:
            lbl = QLabel(title)
            lbl.setObjectName("SectionTitle")
            self.lay.addWidget(lbl)


class StatCard(QFrame):
    def __init__(self, label: str, color: str = theme.ACCENT, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumHeight(86)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 10, 16, 10)
        self.value = QLabel("0")
        self.value.setStyleSheet(f"font-size: 22pt; font-weight: 700; color: {color};")
        cap = QLabel(label)
        cap.setObjectName("Muted")
        lay.addWidget(self.value)
        lay.addWidget(cap)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set(self, v: Any):
        self.value.setText(f"{v:,}" if isinstance(v, int) else str(v))


def severity_item(sev: str) -> QStandardItem:
    it = QStandardItem((sev or "").upper())
    color = theme.SEVERITY_COLORS.get((sev or "").lower(), theme.MUTED)
    it.setForeground(QBrush(QColor(color)))
    f = QFont()
    f.setBold(True)
    it.setFont(f)
    it.setData({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get((sev or "").lower(), 5), Qt.UserRole + 1)
    return it


class _SortProxy(QSortFilterProxyModel):
    def lessThan(self, left, right):
        a, b = left.data(Qt.UserRole + 1), right.data(Qt.UserRole + 1)
        if a is not None and b is not None:
            return a < b
        return super().lessThan(left, right)


class DataTable(QWidget):
    """Searchable, sortable, exportable table. Rows are dicts; the original dict is kept for detail views."""

    row_selected = Signal(dict)
    row_activated = Signal(dict)

    def __init__(self, columns: list[tuple[str, str]], parent=None, searchable: bool = True, severity_key: str = "severity"):
        super().__init__(parent)
        self.columns = columns          # [(key, header)]
        self.severity_key = severity_key
        self.rows: list[dict] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter…")
        self.search.setClearButtonEnabled(True)
        self.count = QLabel("0 rows")
        self.count.setObjectName("Muted")
        exp = QPushButton("Export CSV")
        exp.clicked.connect(self.export_csv)
        if searchable:
            bar.addWidget(self.search, 1)
            bar.addWidget(self.count)
            bar.addWidget(exp)
            lay.addLayout(bar)
        self.model = QStandardItemModel(0, len(columns))
        self.model.setHorizontalHeaderLabels([h for _, h in columns])
        self.proxy = _SortProxy()
        self.proxy.setSourceModel(self.model)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.verticalHeader().setVisible(False)
        self.view.verticalHeader().setDefaultSectionSize(26)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.view.setWordWrap(False)
        lay.addWidget(self.view, 1)
        self.search.textChanged.connect(self._filter)
        self.view.selectionModel().currentRowChanged.connect(self._on_current)
        self.view.doubleClicked.connect(lambda idx: self.row_activated.emit(self._row_at(idx)))

    def _filter(self, text: str):
        self.proxy.setFilterFixedString(text)
        self.count.setText(f"{self.proxy.rowCount()} of {len(self.rows)} rows")

    def set_rows(self, rows: list[dict]):
        self.rows = rows
        self.view.setSortingEnabled(False)
        self.model.removeRows(0, self.model.rowCount())
        for i, r in enumerate(rows):
            items = []
            for key, _ in self.columns:
                val = r.get(key, "")
                if key == self.severity_key:
                    it = severity_item(str(val))
                else:
                    it = QStandardItem("" if val is None else str(val))
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        it.setData(val, Qt.UserRole + 1)
                        it.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                it.setData(i, Qt.UserRole + 2)
                it.setToolTip(str(val)[:500] if val else "")
                items.append(it)
            self.model.appendRow(items)
        self.view.setSortingEnabled(True)
        self.count.setText(f"{len(rows)} rows")
        if rows and len(rows) < 2000:
            self.view.resizeColumnsToContents()
            for c in range(len(self.columns)):
                if self.view.columnWidth(c) > 420:
                    self.view.setColumnWidth(c, 420)

    def append_row(self, row: dict):
        self.rows.append(row)
        items = []
        for key, _ in self.columns:
            val = row.get(key, "")
            it = severity_item(str(val)) if key == self.severity_key else QStandardItem("" if val is None else str(val))
            it.setData(len(self.rows) - 1, Qt.UserRole + 2)
            items.append(it)
        self.model.appendRow(items)
        self.count.setText(f"{len(self.rows)} rows")

    def _row_at(self, proxy_index) -> dict:
        src = self.proxy.mapToSource(proxy_index)
        it = self.model.item(src.row(), 0)
        i = it.data(Qt.UserRole + 2) if it else None
        return self.rows[i] if i is not None and i < len(self.rows) else {}

    def _on_current(self, cur, _prev):
        if cur.isValid():
            self.row_selected.emit(self._row_at(cur))

    def selected_rows(self) -> list[dict]:
        return [self._row_at(i) for i in self.view.selectionModel().selectedRows()]

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "reconx_export.csv", "CSV (*.csv)")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow([h for _, h in self.columns])
            for r in range(self.proxy.rowCount()):
                w.writerow([self.proxy.index(r, c).data() for c in range(len(self.columns))])


class LogConsole(QPlainTextEdit):
    COLORS = {"error": theme.DANGER, "warning": "#ffc53d", "info": theme.TEXT, "debug": theme.MUTED}

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setMaximumBlockCount(5000)
        self.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 9pt;")

    def log(self, level: str, text: str):
        color = self.COLORS.get(level.lower(), theme.TEXT)
        self.appendHtml(f'<span style="color:{color}">{html.escape(text)}</span>')
        self.moveCursor(QTextCursor.End)


class DetailView(QTextBrowser):
    """Rich-text detail pane used for findings, assets and analysis results."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setOpenExternalLinks(True)
        self.document().setDefaultStyleSheet(
            f"h2{{color:#fff;margin:0}} .muted{{color:{theme.MUTED}}} pre{{background:#0a0f17;color:#cfe;padding:6px;"
            f"white-space:pre-wrap}} td{{padding:2px 8px 2px 0}} .k{{color:{theme.MUTED}}} a{{color:{theme.ACCENT_2}}}")

    def show_kv(self, title: str, pairs: list[tuple[str, Any]], extra_html: str = ""):
        rows = "".join(f"<tr><td class='k'>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>" for k, v in pairs)
        self.setHtml(f"<h2>{html.escape(title)}</h2><table>{rows}</table>{extra_html}")


def sev_badge(sev: str) -> str:
    c = theme.SEVERITY_COLORS.get(sev, theme.MUTED)
    return f"<span style='background:{c};color:#000;padding:1px 6px;border-radius:3px;font-weight:700'>{sev.upper()}</span>"


# ------------------------------------------------------------------ charts
class DonutChart(QWidget):
    """Custom-painted donut with legend: data = [(label, value, color)]."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.data: list[tuple[str, float, str]] = []
        self.center_text = ""
        self.setMinimumHeight(200)

    def set_data(self, data, center_text: str = ""):
        self.data = [d for d in data if d[1] > 0]
        self.center_text = center_text
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        size = min(h - 20, w * 0.5)
        rect = QRectF(16, (h - size) / 2, size, size)
        total = sum(v for _, v, _ in self.data)
        if not total:
            p.setPen(QPen(QColor(theme.BORDER), 18))
            p.drawEllipse(rect.adjusted(9, 9, -9, -9))
            p.setPen(QColor(theme.MUTED))
            p.drawText(rect, Qt.AlignCenter, "no data")
            return
        start = 90 * 16
        pen_w = max(14, size * 0.16)
        inner = rect.adjusted(pen_w / 2, pen_w / 2, -pen_w / 2, -pen_w / 2)
        for _, v, color in self.data:
            span = -int(v / total * 360 * 16)
            p.setPen(QPen(QColor(color), pen_w, Qt.SolidLine, Qt.FlatCap))
            p.drawArc(inner, start, span)
            start += span
        p.setPen(QColor("#ffffff"))
        f = p.font()
        f.setPointSize(15)
        f.setBold(True)
        p.setFont(f)
        p.drawText(rect, Qt.AlignCenter, self.center_text or str(int(total)))
        f.setPointSize(9)
        f.setBold(False)
        p.setFont(f)
        x = rect.right() + 24
        y = rect.top() + 8
        for label, v, color in self.data:
            p.setBrush(QColor(color))
            p.setPen(Qt.NoPen)
            p.drawRoundedRect(QRectF(x, y + 3, 11, 11), 3, 3)
            p.setPen(QColor(theme.TEXT))
            p.drawText(int(x + 18), int(y + 13), f"{label}  {int(v)}  ({v / total * 100:.0f}%)")
            y += 22


class BarChart(QWidget):
    """Custom-painted horizontal bar chart: data = [(label, value)]."""

    def __init__(self, color: str = theme.ACCENT_2, parent=None):
        super().__init__(parent)
        self.data: list[tuple[str, float]] = []
        self.color = color
        self.setMinimumHeight(200)

    def set_data(self, data):
        self.data = list(data)[:12]
        self.setMinimumHeight(max(160, 26 * len(self.data) + 16))
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        if not self.data:
            p.setPen(QColor(theme.MUTED))
            p.drawText(self.rect(), Qt.AlignCenter, "no data")
            return
        mx = max(v for _, v in self.data) or 1
        label_w = min(170, int(self.width() * 0.38))
        y = 8
        bar_h = 17
        for label, v in self.data:
            p.setPen(QColor(theme.TEXT))
            p.drawText(QRectF(4, y, label_w - 8, bar_h), Qt.AlignVCenter | Qt.AlignRight,
                       p.fontMetrics().elidedText(str(label), Qt.ElideMiddle, label_w - 8))
            avail = self.width() - label_w - 50
            bw = max(2, avail * v / mx)
            p.setBrush(QColor(self.color))
            p.setPen(Qt.NoPen)
            p.drawRoundedRect(QRectF(label_w, y + 2, bw, bar_h - 4), 4, 4)
            p.setPen(QColor(theme.MUTED))
            p.drawText(int(label_w + bw + 6), int(y + bar_h - 4), str(int(v)))
            y += 26


def hline() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.HLine)
    f.setStyleSheet(f"color: {theme.BORDER};")
    return f
