"""Settings: tools, intelligence API keys, ZAP / Nuclei, scan defaults. Saved to config/user.yaml."""
from __future__ import annotations

from PySide6.QtWidgets import (QCheckBox, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QLineEdit, QMessageBox,
                               QPushButton, QScrollArea, QSpinBox, QVBoxLayout, QWidget)

from app.core.configuration import get_config
from app.integrations.tool_runner import tool_status
from app.ui.widgets import BasePage, DataTable
from app.ui.workers import run_task

FIELDS = [
    ("Tools", [("tools.nmap", "Nmap path", "path"), ("tools.nuclei", "Nuclei path", "path"),
               ("tools.subfinder", "Subfinder path", "path"), ("tools.ghidra_headless", "Ghidra analyzeHeadless", "path"),
               ("tools.yara_rules_dir", "YARA rules folder", "text")]),
    ("Vulnerability intelligence", [("intel.nvd_api_key", "NVD API key (optional)", "secret"),
                                    ("intel.nvd_enabled", "Use NVD", "bool"), ("intel.osv_enabled", "Use OSV", "bool"),
                                    ("intel.cache_days", "Cache lifetime (days)", "int")]),
    ("OWASP ZAP", [("zap.enabled", "Enable ZAP module", "bool"), ("zap.api_url", "ZAP API URL", "text"),
                   ("zap.api_key", "ZAP API key", "secret"), ("zap.active_scan", "Allow ZAP active scan (intrusive)", "bool")]),
    ("Nuclei", [("nuclei.enabled", "Enable Nuclei module", "bool"), ("nuclei.severity", "Severities", "text"),
                ("nuclei.tags", "Template tags (empty = all)", "text"), ("nuclei.rate_limit", "Requests / sec", "int")]),
    ("Scan defaults", [("scan.concurrency", "Concurrency", "int"), ("scan.http_concurrency", "HTTP concurrency", "int"),
                       ("scan.rate_limit_per_sec", "HTTP requests / sec", "int"), ("scan.timeout", "Timeout (s)", "int"),
                       ("scan.max_subdomains", "Max subdomains into active phase", "int"),
                       ("scan.max_js_files", "Max JS files", "int"), ("scan.verify_tls", "Verify TLS certificates", "bool"),
                       ("general.user_agent", "User-Agent", "text")]),
]


class SettingsPage(BasePage):
    title = "Settings"
    subtitle = "External tools, intelligence sources and scan defaults. Saved to config/user.yaml."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.add_action("Save settings", self.save, primary=True)
        self.add_action("Detect tools", self.detect)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        w = QWidget()
        lay = QVBoxLayout(w)
        self.widgets = {}
        cfg = get_config()
        for group, fields in FIELDS:
            box = QGroupBox(group)
            form = QFormLayout(box)
            for key, label, kind in fields:
                val = cfg.get(key)
                if kind == "bool":
                    wd = QCheckBox()
                    wd.setChecked(bool(val))
                elif kind == "int":
                    wd = QSpinBox(minimum=0, maximum=100000, value=int(val or 0))
                else:
                    wd = QLineEdit("" if val is None else str(val))
                    if kind == "secret":
                        wd.setEchoMode(QLineEdit.Password)
                if kind == "path":
                    row = QHBoxLayout()
                    row.addWidget(wd, 1)
                    b = QPushButton("Browse…")
                    b.clicked.connect(lambda _=False, target=wd: self._browse(target))
                    row.addWidget(b)
                    form.addRow(label, row)
                else:
                    form.addRow(label, wd)
                self.widgets[key] = (wd, kind)
            lay.addWidget(box)
        tools_box = QGroupBox("Detected tools")
        tl = QVBoxLayout(tools_box)
        self.tools = DataTable([("tool", "Tool"), ("installed", "Installed"), ("version", "Version"), ("path", "Path")],
                               searchable=False)
        self.tools.setMinimumHeight(260)
        tl.addWidget(self.tools)
        lay.addWidget(tools_box)
        lay.addStretch(1)
        scroll.setWidget(w)
        self.body.addWidget(scroll, 1)
        self._detected = False

    def refresh(self):
        if not self._detected:
            self._detected = True
            self.detect()

    def _browse(self, target: QLineEdit):
        path, _ = QFileDialog.getOpenFileName(self, "Select executable")
        if path:
            target.setText(path)

    def detect(self):
        run_task(tool_status, on_result=lambda st: self.tools.set_rows(
            [{"tool": k, "installed": "yes" if v["installed"] else "no", "version": v["version"], "path": v["path"]}
             for k, v in st.items()]))

    def save(self):
        cfg = get_config()
        for key, (wd, kind) in self.widgets.items():
            value = wd.isChecked() if kind == "bool" else wd.value() if kind == "int" else wd.text().strip()
            cfg.set(key, value, persist=False)
            cfg.set_user(key, value)
        cfg.save()
        self.detect()
        QMessageBox.information(self, "ReconX", "Settings saved.")
