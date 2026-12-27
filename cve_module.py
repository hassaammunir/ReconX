"""Pipeline stage: correlate discovered component versions with NVD / OSV and enrich with KEV + EPSS."""
from __future__ import annotations

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding
from app.vulnerability.intelligence.sources import IntelClient, clean_version, cpe_for

OSV_ECOSYSTEMS = {"npm", "PyPI", "Packagist", "Maven", "Go", "RubyGems", "NuGet", "crates.io"}
PER_COMPONENT_DETAIL = 12     # individual findings per component (highest CVSS first); the rest are summarised


class VulnerabilityIntelligenceModule(AssessmentModule):
    name = "intel.cve"
    title = "Vulnerability Intelligence (NVD / OSV / KEV / EPSS)"
    phase = "analysis"
    description = "Maps every versioned component to known CVEs, scores with CVSS, flags CISA-KEV and EPSS exploit likelihood."

    def available(self, ctx):
        if not ctx.kb.components:
            return False, "no versioned components discovered"
        if not (ctx.config.get("intel.nvd_enabled", True) or ctx.config.get("intel.osv_enabled", True)):
            return False, "intelligence sources disabled in settings"
        return True, ""

    async def run(self, ctx: AssessmentContext) -> int:
        client = IntelClient(ctx.db, ctx.config, ctx.http)
        # de-duplicate components; remember every asset each one appears on
        comps: dict[tuple, dict] = {}
        for c in ctx.kb.components:
            ver = clean_version(c["version"])
            if not ver:
                continue
            key = (c["name"].lower(), ver, c.get("ecosystem") or "")
            entry = comps.setdefault(key, {**c, "version": ver, "assets": set()})
            entry["assets"].add(c["asset"])
        ctx.log(f"Correlating {len(comps)} unique component version(s) with vulnerability databases", module=self.name)
        kev = await client.kev()
        total = 0
        for (name, ver, eco), comp in comps.items():
            ctx.check_cancel()
            vulns: list[dict] = []
            source = ""
            try:
                if eco in OSV_ECOSYSTEMS and comp.get("package") and ctx.config.get("intel.osv_enabled", True):
                    vulns = await client.osv_package(eco, comp["package"], ver)
                    source = "OSV"
                elif ctx.config.get("intel.nvd_enabled", True):
                    cpe = cpe_for(comp["name"], ver, comp.get("cpe", ""))
                    if not cpe:
                        ctx.log(f"No CPE mapping for {comp['name']} {ver}; skipped", "debug", self.name)
                        continue
                    vulns = await client.nvd_by_cpe(cpe)
                    source = f"NVD ({cpe})"
            except Exception as e:
                ctx.log(f"Intel lookup failed for {comp['name']} {ver}: {e}", "warning", self.name)
                continue
            if not vulns:
                continue
            cves = [v["id"] for v in vulns if v["id"].startswith("CVE-")]
            epss = await client.epss(cves) if cves else {}
            vulns.sort(key=lambda v: (v["id"] in kev, v.get("cvss") or 0), reverse=True)
            # banner-derived versions can be wrong because distributions backport fixes: lower confidence
            base_conf = 0.8 if comp.get("source") in ("js.analysis", "fingerprint") and eco else \
                0.55 if comp.get("source") == "nmap" else 0.45
            ctx.log(f"{comp['name']} {ver}: {len(vulns)} known vulnerabilit(ies) via {source}", module=self.name)
            for asset in sorted(comp["assets"]):
                for v in vulns[:PER_COMPONENT_DETAIL]:
                    in_kev = v["id"] in kev
                    tags = ["kev"] if in_kev else []
                    if v["id"] in epss:
                        tags.append(f"epss:{epss[v['id']]:.4f}")
                    fix = f" Fixed in: {', '.join(v['fixed_versions'][:5])}." if v.get("fixed_versions") else ""
                    ctx.report(Finding(
                        title=f"{v['id']}: {comp['name']} {ver}" + (" [actively exploited]" if in_kev else ""),
                        severity=v["severity"], cvss=v.get("cvss"), cve=v["id"] if v["id"].startswith("CVE-") else "",
                        cwe=v.get("cwe", ""), asset=asset, source=self.name, category="A06 Vulnerable and Outdated Components",
                        confidence=min(0.95, base_conf + (0.1 if in_kev else 0)),
                        description=(v["description"] or "")[:1500] + fix,
                        remediation=f"Upgrade {comp['name']} to a patched release.{fix}" +
                                    (" This CVE is in CISA's Known Exploited Vulnerabilities catalogue: patch with "
                                     "priority." if in_kev else ""),
                        references=v.get("references", []), tags=tags,
                        evidence=[("component", f"{comp['name']} {ver} detected on {asset} by {comp.get('source')} "
                                                f"({comp.get('evidence', '')})"),
                                  ("intel", f"{source}: {v['id']} CVSS={v.get('cvss')} {v.get('vector', '')}"),
                                  *([("kev", f"CISA KEV since {kev[v['id']]['added']}: {kev[v['id']]['name']}")] if in_kev else []),
                                  *([("epss", f"EPSS probability {epss[v['id']]:.4f}")] if v["id"] in epss else [])]))
                    total += 1
                if len(vulns) > PER_COMPONENT_DETAIL:
                    worst = max((v.get("cvss") or 0) for v in vulns)
                    ctx.report(Finding(
                        title=f"Outdated component: {comp['name']} {ver} ({len(vulns)} known vulnerabilities)",
                        severity="high" if worst >= 7 else "medium", cvss=worst, asset=asset, source=self.name,
                        category="A06 Vulnerable and Outdated Components", confidence=base_conf,
                        description=f"{len(vulns)} published vulnerabilities affect this version; the "
                                    f"{PER_COMPONENT_DETAIL} most severe are listed individually.",
                        remediation=f"Upgrade {comp['name']} to the latest supported release.",
                        evidence=[("all_ids", ", ".join(v["id"] for v in vulns))]))
                    total += 1
            ctx.db.add_relationship(ctx.assessment_id, "technology", f"{comp['name']} {ver}", "has_vulns", "cve_set",
                                    f"{len(vulns)} CVEs")
        return total
