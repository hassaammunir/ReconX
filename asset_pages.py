"""Asset Discovery, Network Intelligence, Passive Reconnaissance and Active Assessment pages."""
from __future__ import annotations

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QSplitter, QTabWidget

from app.reconnaissance.passive.ip_intel import classify_hosting
from app.ui import theme
from app.ui.widgets import BarChart, BasePage, Card, DataTable, DetailView, StatCard


def _no_assessment(page: BasePage) -> bool:
    if not page.state.assessment_id:
        page.empty.setText("Select an assessment in the top bar (or run one from New Assessment).")
        page.empty.show()
        return True
    page.empty.hide()
    return False


def _empty_label(page: BasePage) -> QLabel:
    lbl = QLabel()
    lbl.setObjectName("Muted")
    page.body.addWidget(lbl)
    return lbl


class AssetDiscoveryPage(BasePage):
    title = "Asset Discovery"
    subtitle = "Domains, subdomains and DNS records discovered by the hybrid reconnaissance engine (with provenance)."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.empty = _empty_label(self)
        stats = QHBoxLayout()
        self.c_dom, self.c_sub, self.c_alive, self.c_dns = (StatCard("Domains"), StatCard("Subdomains", theme.ACCENT_2),
                                                            StatCard("Resolving hosts", "#b37feb"), StatCard("DNS records", "#ffc53d"))
        for c in (self.c_dom, self.c_sub, self.c_alive, self.c_dns):
            stats.addWidget(c)
        self.body.addLayout(stats)
        tabs = QTabWidget()
        self.subs = DataTable([("name", "Host"), ("domain", "Domain"), ("ips", "IP addresses"), ("cname", "CNAME"),
                               ("alive_s", "Resolves"), ("sources", "Discovered by")])
        self.dns = DataTable([("name", "Name"), ("rtype", "Type"), ("value", "Value")])
        self.sources_chart = BarChart(theme.ACCENT)
        src_card = Card("Discovery sources")
        src_card.lay.addWidget(self.sources_chart)
        tabs.addTab(self.subs, "Domains & subdomains")
        tabs.addTab(self.dns, "DNS records")
        tabs.addTab(src_card, "Source coverage")
        self.body.addWidget(tabs, 1)

    def refresh(self):
        if _no_assessment(self):
            return
        aid = self.state.assessment_id
        doms = self.db.query("SELECT name, source FROM domains WHERE assessment_id=?", (aid,))
        subs = self.db.query("SELECT * FROM subdomains WHERE assessment_id=? ORDER BY alive DESC, name", (aid,))
        rows = [{"name": d["name"], "domain": d["name"], "ips": "", "cname": "", "alive_s": "", "sources": d["source"]} for d in doms]
        rows += [{**s, "alive_s": "yes" if s["alive"] else "no"} for s in subs]
        self.subs.set_rows(rows)
        dns = self.db.query("SELECT name, rtype, value FROM dns_records WHERE assessment_id=? ORDER BY name, rtype", (aid,))
        self.dns.set_rows(dns)
        self.c_dom.set(len(doms))
        self.c_sub.set(len(subs))
        self.c_alive.set(sum(1 for s in subs if s["alive"]))
        self.c_dns.set(len(dns))
        counts: dict[str, int] = {}
        for s in subs:
            for src in filter(None, s["sources"].split(",")):
                counts[src] = counts.get(src, 0) + 1
        self.sources_chart.set_data(sorted(counts.items(), key=lambda kv: -kv[1]))


class NetworkIntelligencePage(BasePage):
    title = "Network Intelligence"
    subtitle = "IP addresses with ASN / hosting attribution and every exposed network service with version detection."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.empty = _empty_label(self)
        split = QSplitter(Qt.Vertical)
        top = QSplitter(Qt.Horizontal)
        self.ips = DataTable([("address", "IP"), ("ptr", "Reverse DNS"), ("asn", "ASN"), ("asn_org", "Organisation"),
                              ("hosting", "Hosting"), ("country", "Country"), ("cidr", "Prefix"), ("hostnames", "Hostnames")])
        c = Card("Open ports")
        self.port_chart = BarChart("#ffc53d")
        c.lay.addWidget(self.port_chart)
        top.addWidget(self.ips)
        top.addWidget(c)
        top.setSizes([900, 350])
        self.services = DataTable([("ip", "IP"), ("port", "Port"), ("protocol", "Proto"), ("service", "Service"),
                                   ("product", "Product"), ("version", "Version"), ("cpe", "CPE"), ("source", "Source"),
                                   ("banner", "Banner")])
        self.services.row_selected.connect(self._show_service)
        self.detail = DetailView()
        bottom = QSplitter(Qt.Horizontal)
        bottom.addWidget(self.services)
        bottom.addWidget(self.detail)
        bottom.setSizes([900, 350])
        split.addWidget(top)
        split.addWidget(bottom)
        self.body.addWidget(split, 1)

    def refresh(self):
        if _no_assessment(self):
            return
        aid = self.state.assessment_id
        ips = self.db.query("SELECT * FROM ip_addresses WHERE assessment_id=? ORDER BY address", (aid,))
        for r in ips:
            r["hosting"] = classify_hosting(r["asn_org"] or "") if r["asn_org"] else ""
        self.ips.set_rows(ips)
        svcs = self.db.query("SELECT * FROM services WHERE assessment_id=? ORDER BY ip, port", (aid,))
        self.services.set_rows(svcs)
        counts: dict[str, int] = {}
        for s in svcs:
            k = f"{s['port']}/{s['service'] or '?'}"
            counts[k] = counts.get(k, 0) + 1
        self.port_chart.set_data(sorted(counts.items(), key=lambda kv: -kv[1]))

    def _show_service(self, s: dict):
        vulns = self.db.query("""SELECT severity, title FROM vulnerabilities WHERE assessment_id=? AND asset LIKE ?
                                 AND status!='duplicate'""", (self.state.assessment_id, f"{s['ip']}:{s['port']}%"))
        extra = "<h3>Findings</h3>" + "".join(f"<div>[{v['severity'].upper()}] {v['title']}</div>" for v in vulns) if vulns else ""
        import html
        extra += f"<h3>Banner</h3><pre>{html.escape(s.get('banner') or '(none)')}</pre>"
        self.detail.show_kv(f"{s['ip']}:{s['port']}/{s['protocol']}", [("Service", s["service"]), ("Product", s["product"]),
                            ("Version", s["version"]), ("CPE", s["cpe"]), ("Detected by", s["source"])], extra)


class PassiveReconPage(BasePage):
    title = "Passive Reconnaissance"
    subtitle = "Registration data (RDAP), Certificate Transparency history and archived URLs — collected without touching targets."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.empty = _empty_label(self)
        tabs = QTabWidget()
        self.whois = DetailView()
        self.certs = DataTable([("subject", "Domain"), ("common_name", "Common name"), ("issuer", "Issuer"),
                                ("not_before", "Valid from"), ("not_after", "Valid to"), ("names", "Names")])
        self.history = DataTable([("timestamp", "Archived"), ("url", "URL"), ("mime", "Type")])
        self.wildcard = DetailView()
        tabs.addTab(self.whois, "WHOIS / RDAP")
        tabs.addTab(self.certs, "Certificate Transparency")
        tabs.addTab(self.history, "Historical URLs (interesting)")
        tabs.addTab(self.wildcard, "DNS posture")
        self.body.addWidget(tabs, 1)

    def refresh(self):
        if _no_assessment(self):
            return
        aid = self.state.assessment_id
        rows = lambda kind: [{**json.loads(r["data_json"]), "subject": r["subject"], "_src": r["source"]}
                             for r in self.db.query("SELECT * FROM intel WHERE assessment_id=? AND kind=?", (aid, kind))]
        html_parts = []
        for w in rows("whois"):
            ev = w.get("events", {})
            html_parts.append(
                f"<h2>{w['subject']}</h2><table>"
                f"<tr><td class='k'>Registrar</td><td>{w.get('registrar')}</td></tr>"
                f"<tr><td class='k'>Registered</td><td>{ev.get('registration', '')}</td></tr>"
                f"<tr><td class='k'>Expires</td><td>{ev.get('expiration', '')}</td></tr>"
                f"<tr><td class='k'>Last changed</td><td>{ev.get('last changed', '')}</td></tr>"
                f"<tr><td class='k'>Status</td><td>{', '.join(w.get('status', []))}</td></tr>"
                f"<tr><td class='k'>Nameservers</td><td>{', '.join(w.get('nameservers', []))}</td></tr>"
                f"<tr><td class='k'>DNSSEC (delegation)</td><td>{w.get('dnssec')}</td></tr>"
                f"<tr><td class='k'>Source</td><td>{w['_src']}</td></tr></table>")
        self.whois.setHtml("".join(html_parts) or "<p class='muted'>No RDAP data (passive modules not run or no domain targets).</p>")
        self.certs.set_rows(rows("certificate"))
        hist = []
        for h in rows("history"):
            hist += [{**i, "domain": h["subject"]} for i in h.get("interesting", [])]
            hist += [{"timestamp": "", "url": u, "mime": "sample"} for u in h.get("sample", [])[:200]]
        self.history.set_rows(hist)
        dns_findings = self.db.query("""SELECT severity, title, asset, description FROM vulnerabilities WHERE assessment_id=?
                                        AND source='passive.dns'""", (aid,))
        wc = rows("wildcard_dns")
        body = "".join(f"<p><b>[{v['severity'].upper()}]</b> {v['title']} — {v['asset']}<br><span class='muted'>"
                       f"{v['description']}</span></p>" for v in dns_findings)
        body += "".join(f"<p>Wildcard DNS on <b>{w['subject']}</b></p>" for w in wc)
        self.wildcard.setHtml("<h2>Email & DNS security posture</h2>" + (body or "<p class='muted'>No issues recorded.</p>"))


class ActiveAssessmentPage(BasePage):
    title = "Active Assessment"
    subtitle = "Live web endpoints, technology fingerprints, security headers and TLS configuration."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.empty = _empty_label(self)
        tabs = QTabWidget()
        web_split = QSplitter(Qt.Horizontal)
        self.web = DataTable([("url", "URL"), ("status", "Status"), ("title", "Title"), ("server", "Server"),
                              ("header_score", "Headers /100"), ("techs", "Technologies"), ("final_url", "Final URL")])
        self.web.row_selected.connect(self._show_web)
        self.web_detail = DetailView()
        web_split.addWidget(self.web)
        web_split.addWidget(self.web_detail)
        web_split.setSizes([850, 420])
        self.tls = DataTable([("host", "Host"), ("port", "Port"), ("grade", "Grade"), ("protocols", "Protocols"),
                              ("cipher", "Cipher"), ("issuer", "Issuer"), ("days_left", "Days left"), ("key_info", "Key"),
                              ("sans", "SANs")])
        self.tech = DataTable([("name", "Technology"), ("version", "Version"), ("category", "Category"),
                               ("count", "Endpoints"), ("evidence", "Evidence")])
        tabs.addTab(web_split, "Web endpoints")
        tabs.addTab(self.tls, "SSL / TLS")
        tabs.addTab(self.tech, "Technology inventory")
        self.body.addWidget(tabs, 1)

    def refresh(self):
        if _no_assessment(self):
            return
        aid = self.state.assessment_id
        web = self.db.query("SELECT * FROM web_endpoints WHERE assessment_id=? ORDER BY url", (aid,))
        inv: dict[tuple, dict] = {}
        for w in web:
            techs = json.loads(w["technologies_json"] or "[]")
            w["techs"] = ", ".join(f"{t['name']} {t['version']}".strip() for t in techs)
            for t in techs:
                k = (t["name"], t["version"])
                e = inv.setdefault(k, {**t, "count": 0})
                e["count"] += 1
        self.web.set_rows(web)
        self.tech.set_rows(sorted(inv.values(), key=lambda x: -x["count"]))
        self.tls.set_rows(self.db.query("SELECT * FROM tls_results WHERE assessment_id=? ORDER BY grade DESC, host", (aid,)))

    def _show_web(self, w: dict):
        import html
        headers = json.loads(w.get("headers_json") or "{}")
        hdr = "".join(f"<tr><td class='k'>{html.escape(k)}</td><td>{html.escape(str(v))[:300]}</td></tr>" for k, v in headers.items())
        vulns = self.db.query("""SELECT severity, title FROM vulnerabilities WHERE assessment_id=? AND status!='duplicate'
                                 AND (asset=? OR asset=?)""", (self.state.assessment_id, w["url"], w["host"]))
        vh = "".join(f"<div>[{v['severity'].upper()}] {html.escape(v['title'])}</div>" for v in vulns)
        self.web_detail.show_kv(w["url"], [("Status", w["status"]), ("Title", w["title"]), ("Server", w["server"]),
                                ("Final URL", w["final_url"]), ("Content-Type", w["content_type"]),
                                ("Length", w["length"]), ("Security header score", f"{w['header_score']}/100"),
                                ("Technologies", w["techs"])],
                                f"<h3>Findings on this host</h3>{vh or '<p class=muted>none</p>'}<h3>Response headers</h3><table>{hdr}</table>")
