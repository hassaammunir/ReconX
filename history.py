"""Historical asset intelligence from the Internet Archive (Wayback CDX API)."""
from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding

INTERESTING = re.compile(
    r"\.(sql|bak|backup|old|zip|tar|gz|7z|rar|env|log|conf|config|ini|yml|yaml|json|xml|key|pem|db|sqlite|swp)$"
    r"|/(admin|wp-admin|phpmyadmin|\.git|\.svn|debug|console|actuator|swagger|api-docs|graphql)\b", re.I)


class HistoricalAssetsModule(AssessmentModule):
    name = "passive.history"
    title = "Historical Assets (Wayback)"
    phase = "passive"
    description = "Archived URLs for each domain; flags historically exposed sensitive paths and files."

    def available(self, ctx):
        if ctx.mode == "active":
            return False, "passive sources disabled in active-only mode"
        return (True, "") if ctx.kb.domains else (False, "no domain targets")

    async def run(self, ctx: AssessmentContext) -> int:
        total = 0
        for domain in sorted(ctx.kb.domains):
            ctx.check_cancel()
            try:
                r = await ctx.http.get("https://web.archive.org/cdx/search/cdx", timeout=httpx.Timeout(60), params={
                    "url": f"*.{domain}/*", "output": "json", "fl": "original,timestamp,statuscode,mimetype",
                    "collapse": "urlkey", "limit": "3000", "filter": "statuscode:200"})
                rows = r.json() if r.status_code == 200 and r.text.strip() else []
            except (httpx.HTTPError, ValueError) as e:
                ctx.log(f"Wayback failed for {domain}: {e}", "warning", self.name)
                continue
            rows = rows[1:] if rows and rows[0] and rows[0][0] == "original" else rows
            interesting = []
            hosts = set()
            for url, ts, status, mime in rows:
                host = (urlparse(url).hostname or "").lower()
                if host.endswith(domain):
                    hosts.add(host)
                if "?" in url and ctx.scope.url_in_scope(url):
                    ctx.kb.urls.add(url)          # parameterised URLs feed the injection-indicator module
                if INTERESTING.search(urlparse(url).path):
                    interesting.append((url, ts, mime))
            for h in hosts - ctx.kb.hosts:
                ctx.db.add_subdomain(ctx.assessment_id, domain, h, "wayback")
                ctx.kb.hosts.add(h)               # resolved by the subdomain module, which runs next
            ctx.db.add_intel(ctx.assessment_id, "history", domain, {
                "archived_urls": len(rows), "hosts": sorted(hosts),
                "interesting": [{"url": u, "timestamp": t, "mime": m} for u, t, m in interesting[:300]],
                "sample": [r[0] for r in rows[:300]]}, "web.archive.org")
            if interesting:
                ctx.report(Finding(
                    title="Sensitive paths found in web archive history", severity="low", asset=domain,
                    source=self.name, category="Information disclosure", confidence=0.5,
                    description=f"{len(interesting)} archived URL(s) point at backups, configs or admin interfaces. "
                                "Verify they are no longer reachable (the Web scanner checks live exposure).",
                    remediation="Remove legacy files from web roots; request archive removal if they leaked secrets.",
                    evidence=[("wayback", "\n".join(f"{t}  {u}" for u, t, _ in interesting[:50]))]))
            ctx.log(f"Wayback {domain}: {len(rows)} archived URL(s), {len(interesting)} interesting", module=self.name)
            total += len(rows)
        return total
