"""Reports page: generate HTML / PDF / JSON / CSV and manage generated files."""
from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtWidgets import QHBoxLayout, QLabel, QMessageBox, QPushButton

from app.core.configuration import get_config
from app.reporting import report_generator as rg
from app.ui.vulnerabilities.vuln_pages import _open_path
from app.ui.widgets import BasePage, Card, DataTable
from app.ui.workers import run_task


class ReportsPage(BasePage):
    title = "Reports"
    subtitle = ("Professional assessment reports: executive summary, scope, assets, services, findings with evidence, "
                "CVE references, confidence, risk, remediation and historical comparison.")

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        card = Card("Generate report for the selected assessment")
        row = QHBoxLayout()
        self.target = QLabel("No assessment selected")
        row.addWidget(self.target, 1)
        self.buttons = []
        for text, fn, primary in (("HTML report", rg.export_html, True), ("PDF report", rg.export_pdf, True),
                                  ("JSON export", rg.export_json, False), ("CSV findings", rg.export_csv, False)):
            b = QPushButton(text)
            if primary:
                b.setObjectName("Primary")
            b.clicked.connect(lambda _=False, f=fn: self.generate(f))
            row.addWidget(b)
            self.buttons.append(b)
        card.lay.addLayout(row)
        self.body.addWidget(card)
        bar = QHBoxLayout()
        o = QPushButton("Open selected report")
        o.clicked.connect(self.open_selected)
        d = QPushButton("Open reports folder")
        d.clicked.connect(lambda: _open_path(get_config().reports_dir))
        bar.addWidget(o)
        bar.addWidget(d)
        bar.addStretch(1)
        self.body.addLayout(bar)
        self.table = DataTable([("id", "#"), ("created_at", "Created (UTC)"), ("assessment_id", "Assessment"),
                                ("project_name", "Project"), ("format", "Format"), ("path", "File")])
        self.table.row_activated.connect(lambda r: self._open(r.get("path")))
        self.body.addWidget(self.table, 1)

    def refresh(self):
        aid = self.state.assessment_id
        a = self.db.get_assessment(aid) if aid else None
        self.target.setText(f"#{a['id']} · {a['project_name']} · {a['name']} · {a['status']}" if a else "No assessment selected")
        for b in self.buttons:
            b.setEnabled(bool(a))
        self.table.set_rows(self.db.query("""SELECT r.*, p.name AS project_name FROM reports r JOIN assessments a
                                             ON a.id=r.assessment_id JOIN projects p ON p.id=a.project_id ORDER BY r.id DESC"""))

    def generate(self, fn):
        aid = self.state.assessment_id
        if not aid:
            return
        for b in self.buttons:
            b.setEnabled(False)
        run_task(fn, self.db, aid, on_result=self._done, on_error=self._fail)

    def _done(self, path: Path):
        self.refresh()
        if QMessageBox.question(self, "ReconX", f"Report written to:\n{path}\n\nOpen it now?") == QMessageBox.Yes:
            self._open(str(path))

    def _fail(self, e: str):
        self.refresh()
        QMessageBox.critical(self, "ReconX", e)

    def open_selected(self):
        rows = self.table.selected_rows()
        if rows:
            self._open(rows[0]["path"])

    def _open(self, path: str | None):
        if path and os.path.exists(path):
            _open_path(path)
        elif path:
            QMessageBox.warning(self, "ReconX", f"File no longer exists:\n{path}")
