"""ReconX main window: sidebar navigation, global project/assessment selector, page stack, monitoring timer."""
from __future__ import annotations

import json
import logging

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QComboBox, QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
                               QMessageBox, QStackedWidget, QVBoxLayout, QWidget)

from app.core import scheduler
from app.core.configuration import get_config
from app.core.logging_setup import ui_bridge
from app.database.db import Database
from app.ui.assessments.monitoring_pages import HistoryPage, MonitoringPage
from app.ui.assessments.new_assessment_page import NewAssessmentPage
from app.ui.assets.asset_pages import (ActiveAssessmentPage, AssetDiscoveryPage, NetworkIntelligencePage,
                                       PassiveReconPage)
from app.ui.assets.attack_map_page import AttackSurfacePage
from app.ui.dashboard.dashboard_page import DashboardPage
from app.ui.reports.reports_page import ReportsPage
from app.ui.reverse_engineering.binary_page import BinaryPage
from app.ui.reverse_engineering.js_page import JavaScriptPage
from app.ui.settings.settings_page import SettingsPage
from app.ui.vulnerabilities.vuln_pages import VulnIntelPage, WebScannerPage
from app.ui.widgets import AppState
from app.ui.workers import AssessmentWorker

log = logging.getLogger("reconx.ui")

NAV = [("◉", "Dashboard", DashboardPage), ("✚", "New Assessment", NewAssessmentPage),
       ("⌖", "Asset Discovery", AssetDiscoveryPage), ("⛁", "Network Intelligence", NetworkIntelligencePage),
       ("◎", "Passive Reconnaissance", PassiveReconPage), ("⚡", "Active Assessment", ActiveAssessmentPage),
       ("⚠", "Web Vulnerability Scanner", WebScannerPage), ("{}", "JavaScript Reverse Engineering", JavaScriptPage),
       ("⬢", "Binary Analysis", BinaryPage), ("☣", "Vulnerability Intelligence", VulnIntelPage),
       ("⬡", "Attack Surface Map", AttackSurfacePage), ("⟳", "Continuous Monitoring", MonitoringPage),
       ("☰", "Assessment History", HistoryPage), ("⎙", "Reports", ReportsPage), ("⚙", "Settings", SettingsPage)]


class MainWindow(QMainWindow):
    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        self.state = AppState(db)
        self.setWindowTitle("ReconX — Intelligent Attack Surface & Vulnerability Assessment Platform")
        self.resize(1560, 940)
        root = QWidget()
        root.setObjectName("root")
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(258)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 18, 0, 12)
        brand = QLabel("  ⬡ RECONX")
        brand.setObjectName("Brand")
        sub = QLabel("    Attack surface intelligence platform")
        sub.setObjectName("BrandSub")
        sl.addWidget(brand)
        sl.addWidget(sub)
        sl.addSpacing(14)
        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        for icon, label, _ in NAV:
            QListWidgetItem(f"{icon:<3}  {label}", self.nav)
        sl.addWidget(self.nav, 1)
        ver = QLabel("    v1.0 · authorised testing only")
        ver.setObjectName("BrandSub")
        sl.addWidget(ver)
        h.addWidget(side)

        main = QVBoxLayout()
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)
        top = QFrame()
        top.setObjectName("TopBar")
        tl = QHBoxLayout(top)
        tl.setContentsMargins(22, 8, 22, 8)
        tl.addWidget(QLabel("Project"))
        self.project_cb = QComboBox()
        self.project_cb.setMinimumWidth(220)
        tl.addWidget(self.project_cb)
        tl.addSpacing(16)
        tl.addWidget(QLabel("Assessment"))
        self.assess_cb = QComboBox()
        self.assess_cb.setMinimumWidth(420)
        tl.addWidget(self.assess_cb)
        tl.addStretch(1)
        self.monitor_lbl = QLabel("")
        self.monitor_lbl.setObjectName("Muted")
        tl.addWidget(self.monitor_lbl)
        main.addWidget(top)

        self.stack = QStackedWidget()
        self.pages = []
        for _, _, cls in NAV:
            p = cls(self.state)
            self.pages.append(p)
            self.stack.addWidget(p)
        main.addWidget(self.stack, 1)
        mw = QWidget()
        mw.setLayout(main)
        h.addWidget(mw, 1)
        self.setCentralWidget(root)
        self.statusBar().showMessage("Ready")
        ui_bridge.listeners.append(lambda lvl, line: QTimer.singleShot(0, lambda: self.statusBar().showMessage(line[:220], 8000)))

        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.project_cb.currentIndexChanged.connect(self._project_selected)
        self.assess_cb.currentIndexChanged.connect(self._assessment_selected)
        self.state.assessment_changed.connect(self._sync_assessment_combo)
        self.state.project_changed.connect(lambda _: self._fill_assessments())
        self.state.data_changed.connect(self._reload_selectors)

        monitoring = self.pages[[n for _, n, _ in NAV].index("Continuous Monitoring")]
        monitoring.run_requested = self.run_schedule
        self._monitor_worker: AssessmentWorker | None = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check_schedules)
        self.timer.start(int(get_config().get("monitoring.check_interval_sec", 60)) * 1000)

        self._reload_selectors()
        latest = db.list_assessments(limit=1)
        if latest:
            self.state.set_project(latest[0]["project_id"])
            self.state.set_assessment(latest[0]["id"])
        self.nav.setCurrentRow(0)
        QTimer.singleShot(1500, self.check_schedules)

    # ------------------------------------------------------- selectors
    def _reload_selectors(self):
        self.project_cb.blockSignals(True)
        self.project_cb.clear()
        self.project_cb.addItem("All projects", None)
        for p in self.db.list_projects():
            self.project_cb.addItem(f"{p['name']}  ({p['target_count']} targets)", p["id"])
        idx = self.project_cb.findData(self.state.project_id)
        self.project_cb.setCurrentIndex(max(idx, 0))
        self.project_cb.blockSignals(False)
        self._fill_assessments()

    def _fill_assessments(self):
        self.assess_cb.blockSignals(True)
        self.assess_cb.clear()
        self.assess_cb.addItem("— select assessment —", None)
        for a in self.db.list_assessments(self.state.project_id, limit=300):
            self.assess_cb.addItem(f"#{a['id']} · {a['project_name']} · {a['name']} · {a['status']} · "
                                   f"{a['risk_rating'] or '-'}", a["id"])
        idx = self.assess_cb.findData(self.state.assessment_id)
        self.assess_cb.setCurrentIndex(max(idx, 0))
        self.assess_cb.blockSignals(False)

    def _project_selected(self):
        self.state.set_project(self.project_cb.currentData())

    def _assessment_selected(self):
        aid = self.assess_cb.currentData()
        if aid:
            a = self.db.get_assessment(aid)
            if a and self.state.project_id not in (None, a["project_id"]):
                self.state.project_id = a["project_id"]
        self.state.set_assessment(aid)

    def _sync_assessment_combo(self, aid):
        idx = self.assess_cb.findData(aid)
        if idx < 0:
            self._fill_assessments()
            idx = self.assess_cb.findData(aid)
        self.assess_cb.blockSignals(True)
        self.assess_cb.setCurrentIndex(max(idx, 0))
        self.assess_cb.blockSignals(False)

    # ------------------------------------------------------ monitoring
    def check_schedules(self):
        if self._monitor_worker is not None:
            return
        due = scheduler.due_schedules(self.db)
        self.monitor_lbl.setText(f"⟳ {len(scheduler.list_schedules(self.db))} monitoring schedule(s)")
        if due:
            self.run_schedule(due[0])

    def run_schedule(self, s: dict):
        if self._monitor_worker is not None:
            QMessageBox.information(self, "ReconX", "A scheduled reassessment is already running.")
            return
        scheduler.mark_started(self.db, s)
        name = f"Scheduled reassessment (every {s['interval_hours']} h)"
        w = AssessmentWorker(s["project_id"], name, s["mode"], json.loads(s.get("modules_json") or "[]") or None, {}, self)
        w.finished.connect(self._schedule_done)
        w.failed.connect(lambda e: log.error("scheduled assessment failed: %s", e))
        self._monitor_worker = w
        self.monitor_lbl.setText(f"⟳ reassessing project #{s['project_id']}…")
        w.start()

    def _schedule_done(self):
        self._monitor_worker = None
        self.monitor_lbl.setText("⟳ reassessment finished")
        self.state.data_changed.emit()

    def closeEvent(self, e):
        running = [p.worker for p in self.pages if getattr(p, "worker", None)] + \
                  ([self._monitor_worker] if self._monitor_worker else [])
        if running and QMessageBox.question(self, "ReconX", "An assessment is running. Cancel it and quit?") != QMessageBox.Yes:
            e.ignore()
            return
        for w in running:
            w.cancel()
            w.wait(8000)
        e.accept()
