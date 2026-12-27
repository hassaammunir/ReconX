"""Automated Security Reporting: HTML and PDF assessment reports plus JSON / CSV exports."""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import escape

from app.core.configuration import get_config
from app.core.models import SEVERITIES
from app.database.db import Database
from app.monitoring.change_detection import diff_assessments, summarize

TEMPLATES = Path(__file__).with_name("templates")
SEV_COLORS = {"critical": "#b3123a", "high": "#e0532f", "medium": "#e8a317", "low": "#3b82c4", "info": "#7a8794"}


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:60]


def build_context(db: Database, aid: int) -> dict:
    a = db.get_assessment(aid)
    if not a:
        raise ValueError(f"assessment {aid} not found")
    vulns = [v for v in db.list_vulnerabilities(aid) if v["status"] != "duplicate"]
    for v in vulns:
        v["evidence"] = db.evidence_for(v["id"])[:6]
        v["references"] = json.loads(v["references_json"] or "[]")[:6]
    sev_counts = {s: sum(1 for v in vulns if v["severity"] == s) for s in reversed(SEVERITIES)}
    total = max(1, len(vulns))
    q = lambda sql: db.query(sql, (aid,))
    intel = lambda kind: [{**r, "data": json.loads(r["data_json"])} for r in
                          db.query("SELECT * FROM intel WHERE assessment_id=? AND kind=? ORDER BY id", (aid, kind))]
    prev = db.previous_assessment(a["project_id"], aid)
    changes = diff_assessments(db, prev["id"], aid) if prev else []
    owasp: dict[str, int] = {}
    for v in vulns:
        cat = v["category"] if re.match(r"A\d\d ", v["category"] or "") else "Other / infrastructure"
        owasp[cat] = owasp.get(cat, 0) + 1
    ctx = {
        "a": a, "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "summary": json.loads(a["summary_json"] or "{}"), "config": json.loads(a["config_json"] or "{}"),
        "targets": db.list_targets(a["project_id"]),
        "modules": db.module_statuses(aid),
        "vulns": vulns, "sev_counts": sev_counts, "sev_pct": {s: round(c * 100 / total, 1) for s, c in sev_counts.items()},
        "sev_colors": SEV_COLORS,
        "domains": q("SELECT * FROM domains WHERE assessment_id=? ORDER BY name"),
        "subdomains": q("SELECT * FROM subdomains WHERE assessment_id=? ORDER BY alive DESC, name"),
        "ips": q("SELECT * FROM ip_addresses WHERE assessment_id=? ORDER BY address"),
        "services": q("SELECT * FROM services WHERE assessment_id=? ORDER BY ip, port"),
        "web": q("SELECT * FROM web_endpoints WHERE assessment_id=? ORDER BY url"),
        "tls": q("SELECT * FROM tls_results WHERE assessment_id=? ORDER BY host"),
        "asset_risk": intel("asset_risk")[:25], "chains": intel("attack_chain")[:15], "systemic": intel("systemic"),
        "whois": intel("whois"), "prev": prev, "changes": changes, "change_summary": summarize(changes),
        "owasp": sorted(owasp.items()),
    }
    ctx["executive"] = executive_summary(ctx)
    return ctx


def executive_summary(c: dict) -> list[str]:
    a, sev = c["a"], c["sev_counts"]
    s = c["summary"]
    paras = [
        f"ReconX performed a {a['mode']} security assessment of project “{escape(a['project_name'])}” "
        f"({len(c['targets'])} registered target(s)) between {a['started_at']} and {a['finished_at'] or 'n/a'} UTC. "
        f"The assessment discovered {s.get('subdomains', len(c['subdomains']))} subdomain(s), {len(c['ips'])} IP address(es), "
        f"{len(c['services'])} exposed network service(s) and {len(c['web'])} web endpoint(s).",
        f"The overall risk rating is <b>{a['risk_rating'] or 'n/a'}</b> (score {a['risk_score'] or 0:.0f}/100), based on "
        f"{len(c['vulns'])} correlated finding(s): {sev['critical']} critical, {sev['high']} high, {sev['medium']} medium, "
        f"{sev['low']} low and {sev['info']} informational.",
    ]
    kev = [v for v in c["vulns"] if "kev" in (v["tags"] or "").split(",")]
    if kev:
        paras.append(f"<b>{len(kev)} finding(s) correspond to vulnerabilities in CISA's Known Exploited Vulnerabilities "
                     f"catalogue</b> and should be remediated immediately.")
    top = [v for v in c["vulns"] if v["severity"] in ("critical", "high")][:5]
    if top:
        paras.append("Priority issues: " + "; ".join(f"{escape(v['title'])} on {escape(v['asset'])}" for v in top) + ".")
    if c["systemic"]:
        paras.append(f"{len(c['systemic'])} weakness(es) repeat across three or more assets, indicating a shared "
                     "configuration or build template that should be fixed centrally.")
    if c["prev"]:
        cs = c["change_summary"]
        paras.append(f"Compared with assessment #{c['prev']['id']}: {cs.get('new_vulnerability', 0)} new and "
                     f"{cs.get('resolved_vulnerability', 0)} resolved finding(s), {cs.get('new_service', 0)} newly exposed "
                     f"service(s), {cs.get('new_subdomain', 0)} new subdomain(s).")
    return paras


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=select_autoescape(["html", "j2"]))
    env.filters["fromjson"] = lambda s: json.loads(s or "[]")
    return env


def render_html(db: Database, aid: int, pdf: bool = False) -> str:
    return _env().get_template("report.html.j2").render(**build_context(db, aid), pdf=pdf)


def _out_path(db: Database, aid: int, ext: str) -> Path:
    a = db.get_assessment(aid)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return get_config().reports_dir / f"ReconX_{_safe(a['project_name'])}_A{aid}_{stamp}.{ext}"


def export_html(db: Database, aid: int) -> Path:
    path = _out_path(db, aid, "html")
    path.write_text(render_html(db, aid), encoding="utf-8")
    db.execute("INSERT INTO reports(assessment_id, format, path) VALUES(?,?,?)", (aid, "html", str(path)))
    return path


def export_pdf(db: Database, aid: int) -> Path:
    from xhtml2pdf import pisa
    path = _out_path(db, aid, "pdf")
    html = render_html(db, aid, pdf=True)
    with open(path, "wb") as fh:
        result = pisa.CreatePDF(html, dest=fh, encoding="utf-8")
    if result.err:
        raise RuntimeError(f"PDF generation failed with {result.err} error(s)")
    db.execute("INSERT INTO reports(assessment_id, format, path) VALUES(?,?,?)", (aid, "pdf", str(path)))
    return path


def export_json(db: Database, aid: int) -> Path:
    c = build_context(db, aid)
    path = _out_path(db, aid, "json")
    keep = {k: c[k] for k in ("a", "summary", "targets", "vulns", "domains", "subdomains", "ips", "services", "web",
                              "tls", "asset_risk", "chains", "systemic", "changes")}
    path.write_text(json.dumps(keep, indent=2, default=str), encoding="utf-8")
    db.execute("INSERT INTO reports(assessment_id, format, path) VALUES(?,?,?)", (aid, "json", str(path)))
    return path


def export_csv(db: Database, aid: int) -> Path:
    path = _out_path(db, aid, "csv")
    cols = ["severity", "risk_score", "title", "asset", "cve", "cvss", "cwe", "category", "confidence", "sources",
            "description", "remediation"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for v in db.list_vulnerabilities(aid):
            if v["status"] != "duplicate":
                w.writerow(v)
    db.execute("INSERT INTO reports(assessment_id, format, path) VALUES(?,?,?)", (aid, "csv", str(path)))
    return path
