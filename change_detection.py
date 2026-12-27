"""Asset Change Detection: diffs two assessments of the same project and records monitoring events."""
from __future__ import annotations

from app.core.engine import AssessmentContext, AssessmentModule
from app.database.db import Database


def _set(db: Database, sql: str, aid: int) -> dict[str, dict]:
    return {r["k"]: r for r in db.query(sql, (aid,))}


SNAPSHOTS = {
    "subdomain": "SELECT name AS k, ips FROM subdomains WHERE assessment_id=? AND alive=1",
    "ip": "SELECT address AS k, asn_org FROM ip_addresses WHERE assessment_id=?",
    "service": "SELECT ip || ':' || port || '/' || protocol AS k, service, product, version FROM services WHERE assessment_id=?",
    "web": "SELECT url AS k, status, title, server, technologies_json FROM web_endpoints WHERE assessment_id=?",
    "tls": "SELECT host || ':' || port AS k, not_after, issuer, protocols, grade FROM tls_results WHERE assessment_id=?",
    "vulnerability": "SELECT fingerprint AS k, title, severity, asset FROM vulnerabilities WHERE assessment_id=? AND status!='duplicate'",
    "dns": "SELECT name || ' ' || rtype || ' ' || value AS k, name FROM dns_records WHERE assessment_id=? AND rtype IN ('A','AAAA','CNAME','MX','NS')",
}
NEW_SEVERITY = {"subdomain": "low", "ip": "low", "service": "medium", "web": "low", "tls": "info", "dns": "info"}


def diff_assessments(db: Database, old_id: int, new_id: int) -> list[dict]:
    """Return [{event_type, asset, details, severity}] describing what changed from old to new."""
    events: list[dict] = []
    for kind, sql in SNAPSHOTS.items():
        old, new = _set(db, sql, old_id), _set(db, sql, new_id)
        for k in sorted(set(new) - set(old)):
            row = new[k]
            if kind == "vulnerability":
                events.append({"event_type": "new_vulnerability", "asset": row["asset"],
                               "details": f"{row['title']} ({row['severity']})", "severity": row["severity"]})
            elif kind == "service":
                events.append({"event_type": "new_service", "asset": k,
                               "details": f"newly exposed: {row['service']} {row['product']} {row['version']}".strip(),
                               "severity": "medium"})
            else:
                events.append({"event_type": f"new_{kind}", "asset": k, "details": _describe(kind, row),
                               "severity": NEW_SEVERITY.get(kind, "info")})
        for k in sorted(set(old) - set(new)):
            row = old[k]
            if kind == "vulnerability":
                events.append({"event_type": "resolved_vulnerability", "asset": row["asset"],
                               "details": f"{row['title']} ({row['severity']}) no longer detected", "severity": "info"})
            else:
                events.append({"event_type": f"removed_{kind}", "asset": k, "details": _describe(kind, row),
                               "severity": "info"})
        for k in sorted(set(old) & set(new)):
            changes = []
            for col in old[k]:
                if col == "k":
                    continue
                if (old[k][col] or "") != (new[k][col] or ""):
                    changes.append(f"{col}: {str(old[k][col])[:60]!r} → {str(new[k][col])[:60]!r}")
            if changes and kind != "vulnerability":
                sev = "medium" if kind == "service" and any(c.startswith("version") for c in changes) else "info"
                if kind == "tls" and any(c.startswith("grade") for c in changes):
                    sev = "low"
                events.append({"event_type": f"changed_{kind}", "asset": k, "details": "; ".join(changes), "severity": sev})
            elif kind == "vulnerability" and old[k]["severity"] != new[k]["severity"]:
                events.append({"event_type": "severity_changed", "asset": new[k]["asset"],
                               "details": f"{new[k]['title']}: {old[k]['severity']} → {new[k]['severity']}",
                               "severity": new[k]["severity"]})
    return events


def _describe(kind: str, row: dict) -> str:
    if kind == "subdomain":
        return f"resolves to {row['ips']}"
    if kind == "ip":
        return row.get("asn_org") or ""
    if kind == "web":
        return f"[{row['status']}] {row['title'] or ''} {row['server'] or ''}".strip()
    if kind == "tls":
        return f"cert until {row['not_after']} issuer {row['issuer']} grade {row['grade']}"
    return ""


def summarize(events: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for e in events:
        out[e["event_type"]] = out.get(e["event_type"], 0) + 1
    return out


class ChangeDetectionModule(AssessmentModule):
    name = "analysis.changes"
    title = "Change Detection (vs previous assessment)"
    phase = "analysis"
    description = "Compares with the previous completed assessment of this project: new/removed assets, services, findings."

    def available(self, ctx):
        prev = ctx.db.one("""SELECT id FROM assessments WHERE project_id=? AND id<? AND status IN ('completed','partial')
                             ORDER BY id DESC LIMIT 1""", (ctx.project_id, ctx.assessment_id))
        if not prev:
            return False, "first assessment of this project: baseline recorded"
        self._prev = prev["id"]
        return True, ""

    async def run(self, ctx: AssessmentContext) -> int:
        events = diff_assessments(ctx.db, self._prev, ctx.assessment_id)
        for e in events:
            ctx.db.add_monitoring_event(ctx.project_id, ctx.assessment_id, self._prev, e["event_type"], e["asset"],
                                        e["details"], e["severity"])
        s = summarize(events)
        ctx.log(f"Changes vs assessment #{self._prev}: " + (", ".join(f"{k}={v}" for k, v in s.items()) or "none"),
                module=self.name)
        ctx.emit({"type": "changes", "summary": s})
        return len(events)
