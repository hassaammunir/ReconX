"""Continuous Monitoring and Assessment History pages."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QDoubleSpinBox, QGroupBox, QHBoxLayout, QLabel, QMessageBox, QPushButton,
                               QSplitter, QVBoxLayout, QWidget)

from app.core import scheduler
from app.monitoring.change_detection import diff_assessments, summarize
from app.ui.widgets import BasePage, DataTable, StatCard


class MonitoringPage(BasePage):
    title = "Continuous Monitoring"
    subtitle = ("Scheduled reassessments with automatic change detection: new assets, newly exposed services, "
                "new / resolved vulnerabilities and configuration changes. Keep ReconX open, or run `python main.py --monitor`.")

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        stats = QHBoxLayout()
        self.c_sched = StatCard("Active schedules")
        self.c_new = StatCard("New findings (30 d)", "#ff7a45")
        self.c_res = StatCard("Resolved findings (30 d)", "#14d3a8")
        self.c_svc = StatCard("Newly exposed services (30 d)", "#ffc53d")
        for c in (self.c_sched, self.c_new, self.c_res, self.c_svc):
            stats.addWidget(c)
        self.body.addLayout(stats)

        box = QGroupBox("Schedule a reassessment")
        bl = QHBoxLayout(box)
        self.project = QComboBox()
        self.interval = QDoubleSpinBox(minimum=0.25, maximum=24 * 30, value=24.0, suffix=" h")
        self.mode = QComboBox()
        self.mode.addItems(["passive", "hybrid", "active"])
        add = QPushButton("Add schedule")
        add.setObjectName("Primary")
        add.clicked.connect(self.add)
        for w in (QLabel("Project"), self.project, QLabel("Every"), self.interval, QLabel("Mode"), self.mode, add):
            bl.addWidget(w)
        bl.addStretch(1)
        self.body.addWidget(box)

        split = QSplitter(Qt.Vertical)
        sw = QWidget()
        sl = QVBoxLayout(sw)
        sl.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        for text, fn in (("Run now", self.run_now), ("Enable / disable", self.toggle), ("Delete", self.delete)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        row.addStretch(1)
        sl.addLayout(row)
        self.schedules = DataTable([("id", "#"), ("project_name", "Project"), ("interval_hours", "Interval (h)"),
                                    ("mode", "Mode"), ("enabled_s", "Enabled"), ("last_run", "Last run (UTC)"),
                                    ("next_run", "Next run (UTC)")], searchable=False)
        sl.addWidget(self.schedules)
        self.events = DataTable([("created_at", "When"), ("project_name", "Project"), ("assessment_id", "Assessment"),
                                 ("event_type", "Change"), ("asset", "Asset"), ("details", "Details"), ("severity", "Severity")])
        split.addWidget(sw)
        split.addWidget(self.events)
        split.setSizes([220, 500])
        self.body.addWidget(split, 1)
        self.run_requested = None   # set by MainWindow: callable(schedule_dict)

    def refresh(self):
        cur = self.project.currentData()
        self.project.clear()
        for p in self.db.list_projects():
            self.project.addItem(p["name"], p["id"])
        if cur:
            self.project.setCurrentIndex(max(0, self.project.findData(cur)))
        rows = scheduler.list_schedules(self.db)
        for r in rows:
            r["enabled_s"] = "yes" if r["enabled"] else "no"
        self.schedules.set_rows(rows)
        self.events.set_rows(self.db.list_events(self.state.project_id, limit=1000))
        recent = lambda t: self.db.scalar("SELECT COUNT(*) FROM monitoring_events WHERE event_type=? AND "
                                          "created_at >= datetime('now','-30 days')", (t,)) or 0
        self.c_sched.set(sum(1 for r in rows if r["enabled"]))
        self.c_new.set(recent("new_vulnerability"))
        self.c_res.set(recent("resolved_vulnerability"))
        self.c_svc.set(recent("new_service"))

    def add(self):
        pid = self.project.currentData()
        if not pid:
            QMessageBox.warning(self, "ReconX", "Create a project (run an assessment) first.")
            return
        mode = self.mode.currentText()
        if mode != "passive":
            unauth = [t["value"] for t in self.db.list_targets(pid) if not t["authorized"]]
            if unauth:
                QMessageBox.warning(self, "ReconX", "Active monitoring needs every target marked as authorised: "
                                    + ", ".join(unauth[:5]))
                return
        scheduler.add_schedule(self.db, pid, self.interval.value(), mode)
        self.refresh()

    def _selected(self):
        rows = self.schedules.selected_rows()
        return rows[0] if rows else None

    def run_now(self):
        s = self._selected()
        if s and self.run_requested:
            self.run_requested(s)

    def toggle(self):
        s = self._selected()
        if s:
            scheduler.set_enabled(self.db, s["id"], not s["enabled"])
            self.refresh()

    def delete(self):
        s = self._selected()
        if s:
            scheduler.delete_schedule(self.db, s["id"])
            self.refresh()


class HistoryPage(BasePage):
    title = "Assessment History"
    subtitle = "Every assessment ever run. Double-click to open; select two of the same project to compare them."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.add_action("Open selected", self.open_selected, primary=True)
        self.add_action("Compare two selected", self.compare)
        self.add_action("Delete selected", self.delete)
        split = QSplitter(Qt.Vertical)
        self.table = DataTable([("id", "#"), ("project_name", "Project"), ("name", "Name"), ("mode", "Mode"),
                                ("status", "Status"), ("risk_rating", "Risk"), ("risk_score", "Score"),
                                ("vuln_count", "Findings"), ("high_count", "Crit+High"), ("started_at", "Started (UTC)"),
                                ("finished_at", "Finished (UTC)")])
        self.table.row_activated.connect(lambda r: self.state.set_assessment(r.get("id")))
        cw = QWidget()
        cl = QVBoxLayout(cw)
        cl.setContentsMargins(0, 0, 0, 0)
        self.cmp_title = QLabel("Comparison")
        self.cmp_title.setObjectName("SectionTitle")
        cl.addWidget(self.cmp_title)
        self.cmp = DataTable([("event_type", "Change"), ("asset", "Asset"), ("details", "Details"), ("severity", "Severity")])
        cl.addWidget(self.cmp)
        split.addWidget(self.table)
        split.addWidget(cw)
        split.setSizes([400, 350])
        self.body.addWidget(split, 1)

    def refresh(self):
        self.table.set_rows(self.db.list_assessments(None, limit=2000))

    def open_selected(self):
        rows = self.table.selected_rows()
        if rows:
            self.state.set_project(rows[0]["project_id"])
            self.state.set_assessment(rows[0]["id"])

    def compare(self):
        rows = self.table.selected_rows()
        if len(rows) != 2:
            QMessageBox.information(self, "ReconX", "Select exactly two assessments (Ctrl+click).")
            return
        a, b = sorted(rows, key=lambda r: r["id"])
        if a["project_id"] != b["project_id"]:
            QMessageBox.warning(self, "ReconX", "Both assessments must belong to the same project.")
            return
        events = diff_assessments(self.db, a["id"], b["id"])
        s = summarize(events)
        self.cmp_title.setText(f"Assessment #{a['id']} → #{b['id']}: " + (", ".join(f"{k.replace('_', ' ')} {v}"
                                                                                   for k, v in s.items()) or "no changes"))
        self.cmp.set_rows(events)

    def delete(self):
        rows = self.table.selected_rows()
        if rows and QMessageBox.question(self, "ReconX", f"Permanently delete {len(rows)} assessment(s) and all their "
                                                         "results? This cannot be undone.") == QMessageBox.Yes:
            for r in rows:
                self.db.delete_assessment(r["id"])
                if self.state.assessment_id == r["id"]:
                    self.state.set_assessment(None)
            self.state.data_changed.emit()
