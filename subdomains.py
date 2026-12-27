"""Subdomain discovery (subfinder + DNS wordlist), resolution, wildcard and takeover detection."""
from __future__ import annotations

import asyncio
import secrets

from app.core.configuration import RULES_DIR
from app.core.engine import AssessmentContext, AssessmentModule, gather_limited
from app.core.models import Finding
from app.integrations.tool_runner import run_tool
from app.network import dns_utils

# CNAME suffix -> provider. A CNAME to one of these whose target no longer exists is a takeover candidate.
TAKEOVER_PROVIDERS = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3", "s3-website": "AWS S3", "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk", "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure", "cloudapp.azure.com": "Azure", "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob", "azureedge.net": "Azure CDN", "myshopify.com": "Shopify",
    "ghost.io": "Ghost", "netlify.app": "Netlify", "netlify.com": "Netlify", "vercel.app": "Vercel",
    "surge.sh": "Surge", "bitbucket.io": "Bitbucket", "wordpress.com": "WordPress.com",
    "pantheonsite.io": "Pantheon", "zendesk.com": "Zendesk", "readme.io": "ReadMe", "fly.dev": "Fly.io",
    "helpscoutdocs.com": "HelpScout", "unbouncepages.com": "Unbounce", "webflow.io": "Webflow",
}


def load_wordlist(limit: int = 5000) -> list[str]:
    path = RULES_DIR / "wordlists" / "subdomains.txt"
    if not path.exists():
        return []
    words = [w.strip().lower() for w in path.read_text(encoding="utf-8").splitlines()]
    return [w for w in words if w and not w.startswith("#")][:limit]


def takeover_provider(cname: str) -> str | None:
    cname = cname.lower().rstrip(".")
    for suffix, provider in TAKEOVER_PROVIDERS.items():
        if cname.endswith(suffix) or f".{suffix}." in cname + ".":
            return provider
    return None


class SubdomainDiscoveryModule(AssessmentModule):
    name = "passive.subdomains"
    title = "Subdomain Discovery & Resolution"
    phase = "passive"
    description = "subfinder (if installed), DNS wordlist, resolution, wildcard detection, dangling-CNAME takeover check."

    def available(self, ctx):
        return (True, "") if ctx.kb.domains or ctx.kb.hosts else (False, "no domain targets")

    async def run(self, ctx: AssessmentContext) -> int:
        resolver = dns_utils.make_resolver(ctx.timeout / 2)
        candidates: dict[str, set[str]] = {h: set() for h in ctx.kb.hosts}   # already recorded by earlier modules

        subfinder = ctx.config.tool_path("subfinder")
        for domain in sorted(ctx.kb.domains):
            ctx.check_cancel()
            if subfinder and ctx.mode != "active":
                res = await run_tool([subfinder, "-d", domain, "-silent"], timeout=300)
                found = {l.strip().lower() for l in res.stdout.splitlines() if l.strip().endswith(domain)}
                ctx.log(f"subfinder {domain}: {len(found)} name(s)", module=self.name)
                for n in found:
                    candidates.setdefault(n, set()).add("subfinder")

            wildcard_ips = set((await dns_utils.resolve_host(resolver, f"{secrets.token_hex(6)}.{domain}"))[0])
            if wildcard_ips:
                ctx.log(f"Wildcard DNS detected on {domain} -> {sorted(wildcard_ips)}; brute-force results filtered",
                        "warning", self.name)
                ctx.db.add_intel(ctx.assessment_id, "wildcard_dns", domain, sorted(wildcard_ips), "dns")
            if ctx.config.get("scan.subdomain_bruteforce", True):
                words = load_wordlist()
                ctx.log(f"DNS wordlist: resolving {len(words)} candidate(s) under {domain}", module=self.name)
                results = await gather_limited(ctx.concurrency, [dns_utils.resolve_host(resolver, f"{w}.{domain}") for w in words])
                for w, r in zip(words, results):
                    if isinstance(r, Exception):
                        continue
                    ips, cname, _ = r
                    if ips and not set(ips) <= wildcard_ips:
                        candidates.setdefault(f"{w}.{domain}", set()).add("dns-bruteforce")

        hosts = sorted(candidates)[: int(ctx.config.get("scan.max_subdomains", 500))]
        ctx.log(f"Resolving {len(hosts)} host name(s)", module=self.name)
        resolved = await gather_limited(ctx.concurrency, [dns_utils.resolve_host(resolver, h) for h in hosts])
        alive = 0
        for host, r in zip(hosts, resolved):
            if isinstance(r, Exception):
                continue
            ips, cname, nx = r
            domain = next((d for d in ctx.kb.domains if host == d or host.endswith("." + d)), host)
            for src in (candidates[host] or {""}):
                if host != domain:
                    ctx.db.add_subdomain(ctx.assessment_id, domain, host, src, ips, cname)
            if ips:
                alive += 1
                ctx.add_host_ips(host, ips)
                for ip in ips:
                    ctx.db.add_relationship(ctx.assessment_id, "host", host, "resolves_to", "ip", ip)
                ctx.asset("host", host, ", ".join(ips))
            if cname:
                ctx.db.add_relationship(ctx.assessment_id, "host", host, "cname", "host", cname)
                await self._takeover_check(ctx, resolver, host, cname)
            if host != domain:
                ctx.db.add_relationship(ctx.assessment_id, "domain", domain, "has_subdomain", "host", host)
        ctx.log(f"{alive}/{len(hosts)} host(s) resolve", module=self.name)
        return len(hosts)

    async def _takeover_check(self, ctx, resolver, host: str, cname: str) -> None:
        provider = takeover_provider(cname)
        target_ips, _, nx = await dns_utils.resolve_host(resolver, cname)
        if nx or (provider and not target_ips):
            ctx.report(Finding(
                title=f"Possible subdomain takeover ({provider or 'dangling CNAME'})",
                severity="high" if provider else "medium", asset=host, source=self.name,
                category="A05 Security Misconfiguration", cwe="CWE-350", confidence=0.8 if provider else 0.6,
                description=f"{host} is a CNAME to {cname}, which does not resolve. If the resource at "
                            f"{provider or 'the target'} can be claimed by anyone, the subdomain can be hijacked.",
                remediation="Remove the stale DNS record or re-claim the resource at the provider.",
                evidence=[("dns", f"{host} CNAME {cname}"), ("dns", f"{cname}: {'NXDOMAIN' if nx else 'no A/AAAA'}")]))
