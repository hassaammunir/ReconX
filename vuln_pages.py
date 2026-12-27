"""Web Vulnerability Scanner and Vulnerability Intelligence pages."""
from __future__ import annotations

import asyncio
import html
import json
import os
import subprocess
import sys

import httpx
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QSplitter,
                               QTabWidget, QVBoxLayout, QWidget)

from app.core.configuration import RULES_DIR, get_config
from app.ui import theme
from app.ui.widgets import BasePage, DataTable, DetailView, sev_badge
from app.ui.workers import run_task
from app.vulnerability.detection.rules_engine import load_rules
from app.vulnerability.intelligence.sources import IntelClient

STATUSES = ["open", "confirmed", "accepted risk", "false positive", "fixed"]


class FindingsView(QWidget):
    """Findings table + evidence-rich detail panel + triage status."""

    def __init__(self, page: BasePage, source_filter: tuple[str, ...] | None = None, parent=None):
        super().__init__(parent)
        self.page = page
        self.db = page.db
        self.source_filter = source_filter
        self.current: dict | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["all severities", "critical", "high", "medium", "low", "info"])
        self.sev_filter.currentIndexChanged.connect(self.refresh)
        self.show_dups = QComboBox()
        self.show_dups.addItems(["correlated (merged)", "include duplicates"])
        self.show_dups.currentIndexChanged.connect(self.refresh)
        bar.addWidget(QLabel("Severity"))
        bar.addWidget(self.sev_filter)
        bar.addWidget(self.show_dups)
        bar.addStretch(1)
        bar.addWidget(QLabel("Triage status"))
        self.status = QComboBox()
        self.status.addItems(STATUSES)
        self.status.setEnabled(False)
        self.status.activated.connect(self._set_status)
        bar.addWidget(self.status)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal)
        self.table = DataTable([("severity", "Severity"), ("risk_score", "Risk"), ("title", "Finding"), ("asset", "Asset"),
                                ("cve", "CVE"), ("cvss", "CVSS"), ("conf", "Confidence"), ("sources", "Sources"),
                                ("status", "Status")])
        self.table.row_selected.connect(self.show)
        self.detail = DetailView()
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([820, 480])
        lay.addWidget(split, 1)

    def refresh(self):
        aid = self.page.state.assessment_id
        if not aid:
            self.table.set_rows([])
            self.detail.setHtml("<p class='muted'>Select an assessment in the top bar.</p>")
            return
        rows = self.db.list_vulnerabilities(aid)
        if self.source_filter:
            rows = [r for r in rows if any(s.startswith(self.source_filter) for s in r["sources"].split(","))]
        if self.show_dups.currentIndex() == 0:
            rows = [r for r in rows if r["status"] != "duplicate"]
        sev = self.sev_filter.currentText()
        if sev != "all severities":
            rows = [r for r in rows if r["severity"] == sev]
        for r in rows:
            r["conf"] = f"{r['confidence']:.0%}"
        self.table.set_rows(rows)

    def show(self, v: dict):
        if not v:
            return
        self.current = v
        self.status.setEnabled(True)
        self.status.setCurrentText(v["status"] if v["status"] in STATUSES else "open")
        ev = self.db.evidence_for(v["id"])
        refs = json.loads(v["references_json"] or "[]")
        e_html = "".join(f"<p class='muted'>{html.escape(e['kind'])}</p><pre>{html.escape(e['content'][:3000])}</pre>" for e in ev)
        r_html = "".join(f"<div><a href='{html.escape(r)}'>{html.escape(r)}</a></div>" for r in refs[:12])
        tags = v["tags"] or ""
        kev = "kev" in tags.split(",")
        self.detail.setHtml(
            f"<h2>{html.escape(v['title'])}</h2><p>{sev_badge(v['severity'])} &nbsp; Risk <b>{v['risk_score']}</b>/10 · "
            f"Confidence {v['confidence']:.0%}{' · CVSS ' + str(v['cvss']) if v['cvss'] else ''}"
            f"{' · <b style=color:#ff2e63>CISA KEV</b>' if kev else ''}</p>"
            f"<table><tr><td class='k'>Asset</td><td>{html.escape(v['asset'])}</td></tr>"
            f"<tr><td class='k'>Category</td><td>{html.escape(v['category'] or '')}</td></tr>"
            f"<tr><td class='k'>CVE / CWE</td><td>{v['cve']} {v['cwe']}</td></tr>"
            f"<tr><td class='k'>Detected by</td><td>{html.escape(v['sources'])}</td></tr>"
            f"<tr><td class='k'>Tags</td><td>{html.escape(tags)}</td></tr></table>"
            f"<h3>Description</h3><p>{html.escape(v['description'] or '')}</p>"
            f"<h3>Remediation</h3><p>{html.escape(v['remediation'] or '—')}</p>"
            f"<h3>Evidence ({len(ev)})</h3>{e_html or '<p class=muted>none</p>'}"
            f"{'<h3>References</h3>' + r_html if r_html else ''}")

    def _set_status(self):
        if self.current:
            self.db.execute("UPDATE vulnerabilities SET status=? WHERE id=?", (self.status.currentText(), self.current["id"]))
            self.refresh()


class WebScannerPage(BasePage):
    title = "Web Vulnerability Scanner"
    subtitle = "Findings from the ReconX rule engine, injection indicators, HTTP/TLS analysis, Nuclei and OWASP ZAP."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.add_action("Open rules folder", lambda: _open_path(RULES_DIR / "web"))
        tabs = QTabWidget()
        self.findings = FindingsView(self, ("web.", "active.http", "active.tls", "js."))
        self.rules = DataTable([("id", "Rule ID"), ("name", "Name"), ("severity", "Severity"), ("kind", "Type"),
                                ("category", "Category"), ("cwe", "CWE"), ("paths", "Paths"), ("file", "File")])
        self.rule_errors = QLabel("")
        self.rule_errors.setWordWrap(True)
        self.rule_errors.setStyleSheet(f"color: {theme.DANGER};")
        rules_w = QWidget()
        rl = QVBoxLayout(rules_w)
        rl.addWidget(QLabel("Custom Detection Rules Engine — add YAML files to rules/web/ and they load on the next scan."))
        rl.addWidget(self.rules, 1)
        rl.addWidget(self.rule_errors)
        tabs.addTab(self.findings, "Web findings")
        tabs.addTab(rules_w, "Detection rules")
        self.body.addWidget(tabs, 1)

    def refresh(self):
        self.findings.refresh()
        rules, errors = load_rules()
        self.rules.set_rows([{"id": r.id, "name": r.name, "severity": r.severity, "kind": r.kind, "category": r.category,
                              "cwe": r.cwe, "paths": ", ".join(r.paths), "file": r.file} for r in rules])
        self.rule_errors.setText("\n".join(errors))


class VulnIntelPage(BasePage):
    title = "Vulnerability Intelligence"
    subtitle = "Correlated findings from every engine with CVSS, CISA KEV, EPSS, evidence, confidence and evidence-based risk."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        tabs = QTabWidget()
        self.findings = FindingsView(self)
        self.chains = DataTable([("risk", "Risk"), ("title", "Finding"), ("path", "Attack chain")], searchable=False)
        self.systemic = DataTable([("severity", "Severity"), ("title", "Issue"), ("count", "Assets"), ("assets", "Affected")],
                                  searchable=False)
        self.assets = DataTable([("risk", "Risk"), ("subject", "Asset"), ("ip", "IP"), ("findings", "Findings"), ("cdn", "CDN")],
                                searchable=False)
        lookup = QWidget()
        ll = QVBoxLayout(lookup)
        row = QHBoxLayout()
        self.cve_input = QLineEdit()
        self.cve_input.setPlaceholderText("CVE-2021-44228  or  npm:lodash@4.17.15  or  nginx 1.18.0")
        go = QPushButton("Look up")
        go.setObjectName("Primary")
        go.clicked.connect(self.lookup)
        self.cve_input.returnPressed.connect(self.lookup)
        row.addWidget(self.cve_input, 1)
        row.addWidget(go)
        ll.addLayout(row)
        self.lookup_out = DetailView()
        ll.addWidget(self.lookup_out, 1)
        tabs.addTab(self.findings, "All findings")
        tabs.addTab(self.assets, "Asset risk")
        tabs.addTab(self.chains, "Attack chains")
        tabs.addTab(self.systemic, "Systemic issues")
        tabs.addTab(lookup, "CVE / component lookup")
        self.body.addWidget(tabs, 1)

    def refresh(self):
        self.findings.refresh()
        aid = self.state.assessment_id
        if not aid:
            return
        intel = lambda kind: [{**json.loads(r["data_json"]), "subject": r["subject"]} for r in
                              self.db.query("SELECT * FROM intel WHERE assessment_id=? AND kind=?", (aid, kind))]
        self.chains.set_rows([{"risk": c["risk"], "title": c["title"], "path": "  →  ".join(c["path"])} for c in intel("attack_chain")])
        self.systemic.set_rows([{**s, "count": len(s["assets"]), "assets": ", ".join(s["assets"][:20])} for s in intel("systemic")])
        self.assets.set_rows(sorted(intel("asset_risk"), key=lambda r: -r["risk"]))

    def lookup(self):
        q = self.cve_input.text().strip()
        if not q:
            return
        self.lookup_out.setHtml("<p class='muted'>Querying intelligence sources…</p>")
        run_task(_lookup_blocking, self.db, q, on_result=self._show_lookup,
                 on_error=lambda e: self.lookup_out.setHtml(f"<p style='color:#ff4d6d'>{html.escape(e)}</p>"))

    def _show_lookup(self, items: list[dict]):
        if not items:
            self.lookup_out.setHtml("<p>No known vulnerabilities found.</p>")
            return
        out = [f"<p class='muted'>{len(items)} result(s)</p>"]
        for v in items[:100]:
            out.append(f"<h3>{html.escape(v['id'])} {sev_badge(v.get('severity') or 'info')} "
                       f"{'CVSS ' + str(v['cvss']) if v.get('cvss') else ''}</h3>"
                       f"<p>{html.escape((v.get('description') or '')[:800])}</p>"
                       f"<p class='muted'>{html.escape(v.get('vector') or '')} · source {v.get('source')} "
                       f"{'· fixed in ' + ', '.join(v['fixed_versions']) if v.get('fixed_versions') else ''}</p>")
        self.lookup_out.setHtml("".join(out))


def _lookup_blocking(db, q: str) -> list[dict]:
    from app.vulnerability.intelligence.sources import cpe_for

    async def go():
        async with httpx.AsyncClient(headers={"User-Agent": get_config().get("general.user_agent")}) as http:
            c = IntelClient(db, get_config(), http)
            if q.upper().startswith(("CVE-", "GHSA-")):
                if q.upper().startswith("CVE-"):
                    item = await c.nvd_cve(q.upper())
                    return [item] if item else []
                r = await http.get(f"https://api.osv.dev/v1/vulns/{q}")
                from app.vulnerability.intelligence.sources import parse_osv_vuln
                return [parse_osv_vuln(r.json())] if r.status_code == 200 else []
            if ":" in q and "@" in q:
                eco, rest = q.split(":", 1)
                pkg, ver = rest.rsplit("@", 1)
                eco = {"npm": "npm", "pypi": "PyPI", "packagist": "Packagist", "maven": "Maven", "go": "Go"}.get(eco.lower(), eco)
                return await c.osv_package(eco, pkg, ver)
            parts = q.rsplit(" ", 1)
            if len(parts) == 2:
                cpe = cpe_for(parts[0], parts[1])
                if cpe:
                    return await c.nvd_by_cpe(cpe)
            raise ValueError("Use CVE-YYYY-NNNN, ecosystem:package@version, or '<product> <version>' (e.g. 'OpenSSH 7.4')")
    return asyncio.run(go())


def _open_path(path):
    path = str(path)
    if sys.platform.startswith("win"):
        os.startfile(path)  # noqa: S606
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])
