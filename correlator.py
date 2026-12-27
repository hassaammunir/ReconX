"""ReconX Intelligent Correlation Engine.

1. Builds an asset graph (domain → host → IP → service → technology → CVE, URL → script …) from every module.
2. Attributes each finding to its root host and IP, so findings from different tools about the same asset meet.
3. Merges cross-tool duplicates (same CVE or same normalised issue on the same host) with noisy-OR confidence.
4. Scores every finding (evidence-based risk), every asset, and the whole assessment.
5. Derives attack chains (how an attacker reaches each serious finding from a registered target) and
   systemic issues (one weakness repeated across many assets).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import urlparse

import networkx as nx

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding
from app.database.db import Database
from app.vulnerability.scoring.risk import asset_risk, finding_risk, overall_risk

CDN_ORGS = re.compile(r"cloudflare|akamai|fastly|amazon.*cloudfront|incapsula|edgecast|stackpath|sucuri", re.I)


def build_graph(db: Database, aid: int) -> nx.DiGraph:
    g = nx.DiGraph()
    for r in db.query("SELECT * FROM relationships WHERE assessment_id=?", (aid,)):
        s, d = f"{r['src_type']}:{r['src']}", f"{r['dst_type']}:{r['dst']}"
        g.add_node(s, type=r["src_type"], label=r["src"])
        g.add_node(d, type=r["dst_type"], label=r["dst"])
        g.add_edge(s, d, rel=r["rel"])
    return g


def asset_host(asset: str) -> str:
    """Root host for any asset string: URL, host:port, ip:port, binary label, or js url::path."""
    a = asset.split("::")[0]
    if "://" in a:
        return (urlparse(a).hostname or a).lower()
    if a.startswith("binary:"):
        return a
    if a.count(":") == 1:
        return a.split(":")[0].lower()
    return a.lower()


def _norm(title: str) -> str:
    t = re.sub(r"\(.*?\)|\[.*?\]", "", title.lower())
    return re.sub(r"[^a-z0-9]+", " ", t).strip()


class CorrelationModule(AssessmentModule):
    name = "analysis.correlation"
    title = "Correlation & Risk Scoring"
    phase = "analysis"
    description = "Links findings to assets, merges duplicates across tools, scores risk, derives attack chains."

    def available(self, ctx):
        return True, ""

    async def run(self, ctx: AssessmentContext) -> int:
        return correlate(ctx.db, ctx.assessment_id, ctx)


def correlate(db: Database, aid: int, ctx: AssessmentContext | None = None) -> int:
    log = (lambda m: ctx.log(m, module="analysis.correlation")) if ctx else (lambda m: None)
    g = build_graph(db, aid)
    host_ip: dict[str, str] = {}
    for n, d in g.nodes(data=True):
        if d["type"] == "host":
            ips = [g.nodes[v]["label"] for v in g.successors(n) if g.nodes[v]["type"] == "ip"]
            if ips:
                host_ip[d["label"]] = ips[0]
    cdn_ips = {r["address"] for r in db.query("SELECT address, asn_org FROM ip_addresses WHERE assessment_id=?", (aid,))
               if CDN_ORGS.search(r["asn_org"] or "")}
    cdn_hosts = {h for h, ip in host_ip.items() if ip in cdn_ips} | cdn_ips

    vulns = db.list_vulnerabilities(aid)
    # ---- cross-tool de-duplication
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for v in vulns:
        host = asset_host(v["asset"])
        key = ("cve", v["cve"], host) if v["cve"] else ("issue", _norm(v["title"]), host)
        groups[key].append(v)
    merged = 0
    for key, items in groups.items():
        if len(items) < 2:
            continue
        items.sort(key=lambda x: (x["confidence"], len(x["description"] or "")), reverse=True)
        primary, dups = items[0], items[1:]
        sources = set(filter(None, primary["sources"].split(",")))
        conf = primary["confidence"]
        for d in dups:
            new = set(filter(None, d["sources"].split(","))) - sources
            if new:   # independent corroboration
                conf = 1 - (1 - conf) * (1 - d["confidence"])
                sources |= new
            db.execute("UPDATE vulnerabilities SET status='duplicate' WHERE id=?", (d["id"],))
            db.execute("UPDATE evidence SET vulnerability_id=? WHERE vulnerability_id=?", (primary["id"], d["id"]))
            merged += 1
        db.execute("UPDATE vulnerabilities SET sources=?, confidence=? WHERE id=?",
                   (",".join(sorted(sources)), round(conf, 3), primary["id"]))
    if merged:
        log(f"Merged {merged} duplicate finding(s) reported by multiple sources")

    # ---- risk scoring
    vulns = [v for v in db.list_vulnerabilities(aid) if v["status"] != "duplicate"]
    ev_counts = {r["vulnerability_id"]: r["n"] for r in db.query(
        "SELECT vulnerability_id, COUNT(*) n FROM evidence WHERE vulnerability_id IN "
        "(SELECT id FROM vulnerabilities WHERE assessment_id=?) GROUP BY vulnerability_id", (aid,))}
    per_asset: dict[str, list[float]] = defaultdict(list)
    all_risks = []
    for v in vulns:
        r = finding_risk(v["severity"], v["cvss"], v["confidence"], asset_host(v["asset"]), v["tags"],
                         len(v["sources"].split(",")), ev_counts.get(v["id"], 0), cdn_hosts)
        db.execute("UPDATE vulnerabilities SET risk_score=? WHERE id=?", (r, v["id"]))
        v["risk_score"] = r
        per_asset[asset_host(v["asset"])].append(r)
        all_risks.append(r)
    asset_scores = {a: asset_risk(rs) for a, rs in per_asset.items()}
    score, rating = overall_risk(all_risks)
    db.update_assessment(aid, risk_score=score, risk_rating=rating)
    db.execute("DELETE FROM intel WHERE assessment_id=? AND kind IN ('asset_risk','attack_chain','systemic')", (aid,))
    for a, s in sorted(asset_scores.items(), key=lambda kv: -kv[1]):
        db.add_intel(aid, "asset_risk", a, {"risk": s, "findings": len(per_asset[a]),
                                             "ip": host_ip.get(a, ""), "cdn": a in cdn_hosts}, "correlation")
    log(f"Overall risk {score}/100 ({rating}); {len(asset_scores)} asset(s) scored")

    # ---- attack chains: path from a registered root to each high-risk finding's asset
    roots = [n for n, d in g.nodes(data=True) if d["type"] == "domain" or (d["type"] == "host" and g.in_degree(n) == 0)]
    chains = 0
    for v in sorted(vulns, key=lambda x: -x["risk_score"]):
        if v["risk_score"] < 5 or chains >= 40:
            break
        target = _node_for_asset(g, v["asset"])
        if target is None:
            continue
        best = None
        for root in roots:
            try:
                p = nx.shortest_path(g, root, target)
                if best is None or len(p) < len(best):
                    best = p
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
        path = [g.nodes[n]["label"] for n in best] if best else [v["asset"]]
        steps = [{"type": g.nodes[n]["type"], "value": g.nodes[n]["label"]} for n in best] if best else []
        steps.append({"type": "finding", "value": v["title"]})
        db.add_intel(aid, "attack_chain", v["asset"], {"vulnerability_id": v["id"], "title": v["title"],
                                                        "risk": v["risk_score"], "path": path, "steps": steps},
                     "correlation")
        chains += 1

    # ---- systemic issues: same weakness on >= 3 assets
    by_issue: dict[str, set[str]] = defaultdict(set)
    for v in vulns:
        by_issue[v["cve"] or _norm(v["title"])].add(asset_host(v["asset"]))
    systemic = 0
    for issue, assets in by_issue.items():
        if len(assets) >= 3:
            sample = next(v for v in vulns if (v["cve"] or _norm(v["title"])) == issue)
            db.add_intel(aid, "systemic", issue, {"title": sample["title"], "assets": sorted(assets),
                                                  "severity": sample["severity"]}, "correlation")
            systemic += 1
    if systemic:
        log(f"{systemic} systemic issue(s) affect 3+ assets: fix centrally (templates, base images, CDN config)")
    return len(vulns)


def _node_for_asset(g: nx.DiGraph, asset: str) -> str | None:
    candidates = [f"url:{asset}", f"service:{asset}", f"script:{asset}", f"host:{asset_host(asset)}",
                  f"ip:{asset_host(asset)}", f"domain:{asset_host(asset)}"]
    return next((c for c in candidates if c in g), None)


def graph_for_ui(db: Database, aid: int) -> dict:
    """Nodes/edges for the Attack Surface Map, with per-node risk and finding counts."""
    g = build_graph(db, aid)
    risk = {}
    for r in db.query("SELECT subject, data_json FROM intel WHERE assessment_id=? AND kind='asset_risk'", (aid,)):
        risk[r["subject"]] = json.loads(r["data_json"])["risk"]
    vuln_count: dict[str, int] = defaultdict(int)
    for v in db.query("SELECT asset FROM vulnerabilities WHERE assessment_id=? AND status!='duplicate'", (aid,)):
        node = _node_for_asset(g, v["asset"])
        if node:
            vuln_count[node] += 1
    nodes = [{"id": n, "type": d["type"], "label": d["label"], "risk": risk.get(d["label"], 0.0),
              "findings": vuln_count.get(n, 0)} for n, d in g.nodes(data=True)]
    edges = [{"source": s, "target": t, "rel": d["rel"]} for s, t, d in g.edges(data=True)]
    return {"nodes": nodes, "edges": edges}
