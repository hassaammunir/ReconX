"""New Assessment wizard + live assessment results view."""
from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFormLayout, QGridLayout, QGroupBox,
                               QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
                               QRadioButton, QScrollArea, QSpinBox, QSplitter, QTabWidget, QVBoxLayout, QWidget)

from app.core.configuration import get_config
from app.core.models import classify_target
from app.core.orchestrator import module_catalog
from app.ui import theme
from app.ui.widgets import BasePage, DataTable, LogConsole
from app.ui.workers import AssessmentWorker


class NewAssessmentPage(BasePage):
    title = "New Assessment"
    subtitle = "Register authorised assets, choose passive / active / hybrid assessment and watch results arrive live."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.worker: AssessmentWorker | None = None
        self.catalog = module_catalog()
        split = QSplitter(Qt.Horizontal)
        split.addWidget(self._build_form())
        split.addWidget(self._build_live())
        split.setSizes([520, 900])
        self.body.addWidget(split, 1)
        self._mode_changed()

    # ------------------------------------------------------------- form
    def _build_form(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 8, 0)

        g1 = QGroupBox("1 · Project")
        f1 = QFormLayout(g1)
        self.project = QComboBox()
        self.project.setEditable(True)
        self.project.setInsertPolicy(QComboBox.NoInsert)
        self.project.lineEdit().setPlaceholderText("Existing or new project name")
        self.project.currentTextChanged.connect(self._load_project_targets)
        self.name = QLineEdit()
        self.name.setPlaceholderText("Assessment name (optional)")
        f1.addRow("Project", self.project)
        f1.addRow("Assessment", self.name)
        lay.addWidget(g1)

        g2 = QGroupBox("2 · Target registration")
        v2 = QVBoxLayout(g2)
        self.targets = QPlainTextEdit()
        self.targets.setPlaceholderText("One asset per line:\nexample.com\napi.example.com\n203.0.113.10\n203.0.113.0/28\n"
                                        "https://app.example.com/login\n# comments are ignored")
        self.targets.setMinimumHeight(130)
        self.targets.textChanged.connect(self._preview_targets)
        row = QHBoxLayout()
        load = QPushButton("Load asset list…")
        load.clicked.connect(self._load_file)
        self.preview = QLabel("0 valid targets")
        self.preview.setObjectName("Muted")
        row.addWidget(load)
        row.addWidget(self.preview, 1)
        self.authorized = QCheckBox("I am authorised to actively test every target above\n(written permission / owned assets)")
        self.authorized.toggled.connect(self._mode_changed)
        v2.addWidget(self.targets)
        v2.addLayout(row)
        v2.addWidget(self.authorized)
        lay.addWidget(g2)

        g3 = QGroupBox("3 · Assessment type")
        v3 = QHBoxLayout(g3)
        self.mode_group = QButtonGroup(self)
        for i, (key, label) in enumerate([("passive", "Passive"), ("active", "Active"), ("hybrid", "Hybrid")]):
            rb = QRadioButton(label)
            rb.setProperty("mode", key)
            rb.setToolTip({"passive": "Public sources only: DNS, CT logs, RDAP, ASN, web archive. No packets to targets "
                                      "beyond DNS resolution.",
                           "active": "Port scanning, HTTP probing, TLS, web vulnerability checks, JS analysis.",
                           "hybrid": "Passive discovery feeds the active engine (recommended)."}[key])
            self.mode_group.addButton(rb, i)
            v3.addWidget(rb)
            if key == "hybrid":
                rb.setChecked(True)
        self.mode_group.buttonToggled.connect(lambda *_: self._mode_changed())
        lay.addWidget(g3)

        g4 = QGroupBox("4 · Assessment modules")
        grid = QGridLayout(g4)
        self.module_boxes: dict[str, QCheckBox] = {}
        for i, m in enumerate(self.catalog):
            if m["name"] in ("analysis.correlation", "analysis.changes"):
                continue
            cb = QCheckBox(m["title"].replace("&", "&&"))   # "&" is a Qt mnemonic marker
            cb.setToolTip(m["description"])
            cb.setChecked(m["default"])
            cb.setProperty("phase", m["phase"])
            self.module_boxes[m["name"]] = cb
            grid.addWidget(cb, len(self.module_boxes) - 1, 0)
        note = QLabel("Correlation, risk scoring and change detection always run.")
        note.setObjectName("Muted")
        grid.addWidget(note, len(self.module_boxes), 0)
        lay.addWidget(g4)

        g5 = QGroupBox("5 · Scan configuration")
        f5 = QFormLayout(g5)
        cfg = get_config()
        self.port_profile = QComboBox()
        self.port_profile.addItems(["top100", "web", "top1000", "full", "custom"])
        self.port_profile.setCurrentText(cfg.get("scan.port_profile", "top100"))
        self.custom_ports = QLineEdit(cfg.get("scan.custom_ports", ""))
        self.custom_ports.setPlaceholderText("e.g. 22,80,443,8000-8100")
        self.concurrency = QSpinBox(minimum=1, maximum=500, value=int(cfg.get("scan.concurrency", 50)))
        self.rate = QSpinBox(minimum=1, maximum=500, value=int(cfg.get("scan.rate_limit_per_sec", 20)))
        self.timeout = QSpinBox(minimum=1, maximum=120, value=int(cfg.get("scan.timeout", 8)))
        self.brute = QCheckBox("DNS wordlist subdomain discovery")
        self.brute.setChecked(bool(cfg.get("scan.subdomain_bruteforce", True)))
        self.max_js = QSpinBox(minimum=0, maximum=500, value=int(cfg.get("scan.max_js_files", 40)))
        f5.addRow("Port profile", self.port_profile)
        f5.addRow("Custom ports", self.custom_ports)
        f5.addRow("Concurrency", self.concurrency)
        f5.addRow("HTTP requests / sec", self.rate)
        f5.addRow("Timeout (s)", self.timeout)
        f5.addRow("Max JS files", self.max_js)
        f5.addRow("", self.brute)
        lay.addWidget(g5)

        self.start_btn = QPushButton("▶  Start assessment")
        self.start_btn.setObjectName("Primary")
        self.start_btn.setMinimumHeight(40)
        self.start_btn.clicked.connect(self.start)
        lay.addWidget(self.start_btn)
        lay.addStretch(1)
        scroll.setWidget(w)
        return scroll

    # ------------------------------------------------------------- live
    def _build_live(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(8, 0, 0, 0)
        top = QHBoxLayout()
        self.status_lbl = QLabel("Idle")
        self.status_lbl.setObjectName("SectionTitle")
        self.cancel_btn = QPushButton("■ Cancel")
        self.cancel_btn.setObjectName("Danger")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self.cancel)
        top.addWidget(self.status_lbl, 1)
        top.addWidget(self.cancel_btn)
        lay.addLayout(top)
        self.progress = QProgressBar()
        self.progress.setValue(0)
        lay.addWidget(self.progress)
        self.counters = QLabel("")
        self.counters.setObjectName("Muted")
        lay.addWidget(self.counters)
        tabs = QTabWidget()
        self.mod_table = DataTable([("module", "Module"), ("status", "Status"), ("items", "Items"), ("message", "Notes")],
                                   searchable=False)
        self.asset_table = DataTable([("kind", "Type"), ("value", "Asset"), ("detail", "Details")])
        self.find_table = DataTable([("severity", "Severity"), ("title", "Finding"), ("asset", "Asset"),
                                     ("source", "Source"), ("confidence", "Conf.")])
        self.console = LogConsole()
        tabs.addTab(self.mod_table, "Modules")
        tabs.addTab(self.asset_table, "Discovered assets")
        tabs.addTab(self.find_table, "Findings")
        tabs.addTab(self.console, "Log")
        lay.addWidget(tabs, 1)
        return w

    # ---------------------------------------------------------- helpers
    def refresh(self):
        current = self.project.currentText()
        self.project.blockSignals(True)
        self.project.clear()
        self.project.addItems([p["name"] for p in self.db.list_projects()])
        self.project.setCurrentText(current)
        self.project.blockSignals(False)

    @property
    def mode(self) -> str:
        b = self.mode_group.checkedButton()
        return b.property("mode") if b else "passive"

    def _mode_changed(self):
        active = self.mode in ("active", "hybrid")
        for name, cb in self.module_boxes.items():
            phase = cb.property("phase")
            enabled = not (phase == "active" and not active) and not (self.mode == "active" and phase == "passive"
                                                                       and name != "passive.dns")
            cb.setEnabled(enabled)
        self.start_btn.setEnabled(not (active and not self.authorized.isChecked()) and self.worker is None)
        self.start_btn.setToolTip("Confirm authorisation to enable active testing" if active and not self.authorized.isChecked() else "")

    def _parse_targets(self) -> tuple[list[tuple[str, str]], list[str]]:
        ok, bad = [], []
        for line in self.targets.toPlainText().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            c = classify_target(line)
            (ok.append((c[0].value, c[1])) if c else bad.append(line))
        return ok, bad

    def _preview_targets(self):
        ok, bad = self._parse_targets()
        kinds: dict[str, int] = {}
        for k, _ in ok:
            kinds[k] = kinds.get(k, 0) + 1
        txt = f"{len(ok)} valid target(s): " + ", ".join(f"{n} {k}" for k, n in kinds.items())
        if bad:
            txt += f" · {len(bad)} unrecognised: {', '.join(bad[:3])}"
        self.preview.setText(txt)

    def _load_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Load asset list", "", "Text files (*.txt *.csv *.lst);;All files (*)")
        if path:
            with open(path, encoding="utf-8", errors="replace") as fh:
                self.targets.appendPlainText(fh.read().replace(",", "\n"))

    def _load_project_targets(self, name: str):
        p = self.db.one("SELECT id FROM projects WHERE name=?", (name,))
        if p and not self.targets.toPlainText().strip():
            rows = self.db.list_targets(p["id"])
            self.targets.setPlainText("\n".join(r["value"] for r in rows))
            self.authorized.setChecked(bool(rows) and all(r["authorized"] for r in rows))

    # ------------------------------------------------------------- run
    def start(self):
        pname = self.project.currentText().strip()
        ok, bad = self._parse_targets()
        if not pname:
            QMessageBox.warning(self, "ReconX", "Enter a project name.")
            return
        if not ok:
            QMessageBox.warning(self, "ReconX", "Register at least one valid target.")
            return
        if bad and QMessageBox.question(self, "ReconX", f"{len(bad)} line(s) are not valid targets and will be ignored. "
                                                        "Continue?") != QMessageBox.Yes:
            return
        pid = self.db.create_project(pname)
        authorized = self.authorized.isChecked()
        existing = {t["value"] for t in self.db.list_targets(pid)}
        for ttype, value in ok:
            self.db.add_target(pid, value, ttype, authorized)
        # targets removed from the box are removed from the project so scope always matches what the user sees
        for t in self.db.list_targets(pid):
            if t["value"] in existing and t["value"] not in {v for _, v in ok}:
                self.db.delete_target(t["id"])
        modules = [n for n, cb in self.module_boxes.items() if cb.isChecked() and cb.isEnabled()]
        overrides = {"scan.port_profile": self.port_profile.currentText(), "scan.custom_ports": self.custom_ports.text(),
                     "scan.concurrency": self.concurrency.value(), "scan.rate_limit_per_sec": self.rate.value(),
                     "scan.timeout": self.timeout.value(), "scan.subdomain_bruteforce": self.brute.isChecked(),
                     "scan.max_js_files": self.max_js.value()}
        name = self.name.text().strip() or f"{self.mode.capitalize()} assessment {datetime.now():%Y-%m-%d %H:%M}"
        for t in (self.mod_table, self.asset_table, self.find_table):
            t.set_rows([])
        self.console.clear()
        self._counts = {"assets": 0, "findings": 0, "critical": 0, "high": 0}
        self._mods: dict[str, dict] = {}
        self.state.set_project(pid)
        self.worker = AssessmentWorker(pid, name, self.mode, modules, overrides, self)
        self.worker.event.connect(self._on_event)
        self.worker.failed.connect(self._on_failed)
        self.worker.finished.connect(self._on_finished)
        self.start_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.status_lbl.setText("Starting…")
        self.worker.start()

    def cancel(self):
        if self.worker:
            self.worker.cancel()
            self.status_lbl.setText("Cancelling…")

    def _on_event(self, e: dict):
        t = e.get("type")
        if t == "started":
            self.status_lbl.setText(f"Assessment #{e['assessment_id']} running — {e['mode']} mode, {e['targets']} target(s)")
            self.current_aid = e["assessment_id"]
        elif t == "progress":
            self.progress.setValue(e["percent"])
            if e.get("title"):
                self.progress.setFormat(f"{e['percent']}%  ·  {e['title']}")
        elif t == "module":
            row = self._mods.setdefault(e["module"], {"module": e["module"], "status": "", "items": "", "message": ""})
            row.update(status=e["status"], items=e.get("items", row["items"]), message=e.get("message", ""))
            self.mod_table.set_rows(list(self._mods.values()))
        elif t == "asset":
            self._counts["assets"] += 1
            self.asset_table.append_row(e)
        elif t == "finding":
            self._counts["findings"] += 1
            if e["severity"] in ("critical", "high"):
                self._counts[e["severity"]] += 1
            self.find_table.append_row({**e, "confidence": f"{e['confidence']:.0%}"})
        elif t == "log":
            self.console.log(e.get("level", "info"), f"{datetime.now():%H:%M:%S}  {e['message']}")
        elif t == "done":
            s = e["summary"]
            self.status_lbl.setText(f"Assessment #{e['assessment_id']} {e['status']} — {s['vulns']} finding(s) in "
                                    f"{s.get('duration_sec', 0)} s")
            self.state.set_assessment(e["assessment_id"])
        c = self._counts
        self.counters.setText(f"Assets {c['assets']}  ·  Findings {c['findings']}  ·  "
                              f"<span style='color:{theme.SEVERITY_COLORS['critical']}'>Critical {c['critical']}</span>  ·  "
                              f"High {c['high']}")
        self.counters.setTextFormat(Qt.RichText)

    def _on_failed(self, msg: str):
        self.status_lbl.setText("Assessment failed")
        self.console.log("error", msg)
        QMessageBox.critical(self, "ReconX", msg)

    def _on_finished(self):
        self.worker = None
        self.cancel_btn.setEnabled(False)
        self._mode_changed()
        self.state.data_changed.emit()
