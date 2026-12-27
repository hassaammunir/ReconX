"""Certificate Transparency: subdomains and certificate history from crt.sh (fallback: CertSpotter)."""
from __future__ import annotations

import logging

import httpx

from app.core.engine import AssessmentContext, AssessmentModule

log = logging.getLogger("reconx.ct")


def names_from_ct_rows(rows: list[dict], domain: str) -> set[str]:
    names: set[str] = set()
    for row in rows:
        for field in ("name_value", "common_name"):
            for n in str(row.get(field, "")).split("\n"):
                n = n.strip().lower().lstrip("*.").rstrip(".")
                if n and (n == domain or n.endswith("." + domain)) and " " not in n and "@" not in n:
                    names.add(n)
    return names


class CertificateTransparencyModule(AssessmentModule):
    name = "passive.ct"
    title = "Certificate Transparency"
    phase = "passive"
    description = "Discovers subdomains and certificate history from public CT logs (crt.sh, CertSpotter)."

    def available(self, ctx):
        if ctx.mode == "active":
            return False, "passive sources disabled in active-only mode"
        return (True, "") if ctx.kb.domains else (False, "no domain targets")

    async def run(self, ctx: AssessmentContext) -> int:
        total = 0
        for domain in sorted(ctx.kb.domains):
            ctx.check_cancel()
            rows = await self._crtsh(ctx, domain)
            source = "crt.sh"
            if rows is None:
                rows = await self._certspotter(ctx, domain)
                source = "certspotter"
            if not rows:
                ctx.log(f"CT: no data for {domain}", "warning", self.name)
                continue
            names = names_from_ct_rows(rows, domain)
            for n in sorted(names):
                if n != domain:
                    ctx.db.add_subdomain(ctx.assessment_id, domain, n, source)
                    ctx.kb.hosts.add(n)
                    ctx.db.add_relationship(ctx.assessment_id, "domain", domain, "has_subdomain", "host", n)
            # keep a compact certificate history (latest 150 unique serials)
            seen = set()
            for row in sorted(rows, key=lambda r: str(r.get("not_before", "")), reverse=True):
                serial = row.get("serial_number") or row.get("id")
                if serial in seen:
                    continue
                seen.add(serial)
                ctx.db.add_intel(ctx.assessment_id, "certificate", domain, {
                    "issuer": row.get("issuer_name", ""), "common_name": row.get("common_name", ""),
                    "names": str(row.get("name_value", "")).replace("\n", ", ")[:500],
                    "not_before": row.get("not_before", ""), "not_after": row.get("not_after", ""),
                    "serial": serial}, source)
                if len(seen) >= 150:
                    break
            ctx.log(f"CT {domain}: {len(names)} unique name(s) from {len(rows)} certificate(s) via {source}", module=self.name)
            total += len(names)
        return total

    async def _crtsh(self, ctx, domain: str) -> list[dict] | None:
        try:
            r = await ctx.http.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                                   timeout=httpx.Timeout(60))
            if r.status_code == 200:
                return r.json()
            log.warning("crt.sh returned HTTP %s", r.status_code)
        except (httpx.HTTPError, ValueError) as e:
            log.warning("crt.sh failed for %s: %s", domain, e)
        return None

    async def _certspotter(self, ctx, domain: str) -> list[dict]:
        try:
            r = await ctx.http.get("https://api.certspotter.com/v1/issuances",
                                   params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                                   timeout=httpx.Timeout(30))
            if r.status_code == 200:
                return [{"name_value": "\n".join(i.get("dns_names", [])), "not_before": i.get("not_before"),
                         "not_after": i.get("not_after"), "serial_number": i.get("id"), "issuer_name": ""} for i in r.json()]
        except (httpx.HTTPError, ValueError) as e:
            log.warning("certspotter failed for %s: %s", domain, e)
        return []
