"""JavaScript Reverse Engineering: assessment results + ad-hoc analysis of a URL or local file."""
from __future__ import annotations

import httpx
from PySide6.QtCore import Qt
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton,
                               QSplitter, QTabWidget, QVBoxLayout, QWidget)

from app.core.configuration import get_config
from app.reverse_engineering.javascript.js_analyzer import JSAnalysis, analyze_js
from app.ui.widgets import BasePage, DataTable
from app.ui.workers import run_task


def _fetch_and_analyze(url: str) -> JSAnalysis:
    cfg = get_config()
    r = httpx.get(url, timeout=30, verify=False, follow_redirects=True, headers={"User-Agent": cfg.get("general.user_agent")})
    r.raise_for_status()
    return analyze_js(r.text, str(r.url))


def _file_analyze(path: str) -> JSAnalysis:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return analyze_js(fh.read(), path)


class JavaScriptPage(BasePage):
    title = "JavaScript Reverse Engineering"
    subtitle = ("Client-side intelligence: endpoints, external domains, hardcoded secrets, dangerous sinks, libraries and "
                "source maps — from assessments or ad-hoc analysis of authorised code.")

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        tabs = QTabWidget()
        tabs.addTab(self._assessment_tab(), "From assessment")
        tabs.addTab(self._adhoc_tab(), "Analyse URL / file")
        self.body.addWidget(tabs, 1)

    # --------------------------------------------------------- assessment
    def _assessment_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        split = QSplitter(Qt.Vertical)
        self.files = DataTable([("url", "Script"), ("page", "Loaded by"), ("size", "Bytes"), ("libraries", "Libraries"),
                                ("source_map", "Source map"), ("sha256", "SHA-256")])
        self.files.row_selected.connect(self._filter_findings)
        inner = QTabWidget()
        self.kind_tables = {}
        for kind, label in (("endpoint", "Endpoints"), ("secret", "Secrets"), ("sink", "Sinks"), ("domain", "External domains"),
                            ("library", "Libraries"), ("config", "Config leaks"), ("sourcemap", "Source maps")):
            t = DataTable([("severity", "Severity"), ("value", "Value"), ("context", "Context"), ("line", "Line"),
                           ("script_url", "Script")])
            self.kind_tables[kind] = t
            inner.addTab(t, label)
        split.addWidget(self.files)
        split.addWidget(inner)
        split.setSizes([260, 500])
        lay.addWidget(split)
        return w

    def refresh(self):
        aid = self.state.assessment_id
        if not aid:
            return
        self.files.set_rows(self.db.query("SELECT * FROM js_files WHERE assessment_id=? ORDER BY size DESC", (aid,)))
        self._all = self.db.query("SELECT * FROM js_findings WHERE assessment_id=? ORDER BY script_url, line", (aid,))
        self._fill(self._all)

    def _fill(self, rows):
        for kind, t in self.kind_tables.items():
            t.set_rows([r for r in rows if r["kind"] == kind])

    def _filter_findings(self, f: dict):
        if f and hasattr(self, "_all"):
            self._fill([r for r in self._all if r["script_url"] == f["url"] or r["script_url"].startswith(f["url"] + "::")])

    # -------------------------------------------------------------- ad-hoc
    def _adhoc_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.url = QLineEdit()
        self.url.setPlaceholderText("https://app.example.com/static/js/main.js   (authorised targets only)")
        b1 = QPushButton("Fetch & analyse")
        b1.setObjectName("Primary")
        b1.clicked.connect(self._analyse_url)
        b2 = QPushButton("Open local .js file…")
        b2.clicked.connect(self._analyse_file)
        row.addWidget(self.url, 1)
        row.addWidget(b1)
        row.addWidget(b2)
        lay.addLayout(row)
        self.adhoc_info = QLabel("")
        self.adhoc_info.setObjectName("Muted")
        lay.addWidget(self.adhoc_info)
        split = QSplitter(Qt.Horizontal)
        self.adhoc = DataTable([("kind", "Kind"), ("severity", "Severity"), ("value", "Value"), ("line", "Line"),
                                ("context", "Context")])
        self.adhoc.row_selected.connect(self._jump)
        self.code = QPlainTextEdit()
        self.code.setReadOnly(True)
        self.code.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.code.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 9pt;")
        split.addWidget(self.adhoc)
        split.addWidget(self.code)
        split.setSizes([600, 700])
        lay.addWidget(split, 1)
        return w

    def _analyse_url(self):
        u = self.url.text().strip()
        if not u.startswith("http"):
            QMessageBox.warning(self, "ReconX", "Enter a full http(s) URL.")
            return
        self.adhoc_info.setText("Fetching and analysing…")
        run_task(_fetch_and_analyze, u, on_result=self._show, on_error=lambda e: self.adhoc_info.setText(e))

    def _analyse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open JavaScript", "", "JavaScript (*.js *.mjs *.cjs *.map *.txt);;All (*)")
        if path:
            self.adhoc_info.setText("Analysing…")
            run_task(_file_analyze, path, on_result=self._show, on_error=lambda e: self.adhoc_info.setText(e))

    def _show(self, res: JSAnalysis):
        rows = [{"kind": "endpoint", "severity": "info", "value": e["value"], "line": e["line"], "context": e["kind"]} for e in res.endpoints]
        rows += [{"kind": "secret", "severity": s["severity"], "value": f"{s['type']}: {s['value']}", "line": s["line"],
                  "context": s["context"]} for s in res.secrets]
        rows += [{"kind": "sink", "severity": s["severity"], "value": s["type"], "line": s["line"], "context": s["context"]} for s in res.sinks]
        rows += [{"kind": "domain", "severity": "info", "value": d, "line": 0, "context": ""} for d in res.domains]
        rows += [{"kind": "library", "severity": "info", "value": f"{l['name']} {l['version']}", "line": 0, "context": l["package"]}
                 for l in res.libraries]
        rows += [{"kind": "config", "severity": "low", "value": c["value"], "line": c["line"], "context": c["type"]} for c in res.config]
        if res.source_map:
            rows.append({"kind": "sourcemap", "severity": "medium", "value": res.source_map, "line": 0, "context": ""})
        self.adhoc.set_rows(rows)
        self.code.setPlainText(res.beautified[:3_000_000])
        self.adhoc_info.setText(f"{res.url} · {res.size:,} bytes · {res.functions} functions · AST {'yes' if res.ast_used else 'no (regex)'}"
                                f" · {len(res.endpoints)} endpoints · {len(res.secrets)} secrets · {len(res.sinks)} sinks")

    def _jump(self, row: dict):
        line = int(row.get("line") or 0)
        if line > 0:
            block = self.code.document().findBlockByLineNumber(line - 1)
            cur = QTextCursor(block)
            cur.select(QTextCursor.LineUnderCursor)
            self.code.setTextCursor(cur)
            self.code.centerCursor()
