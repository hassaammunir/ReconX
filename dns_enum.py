"""DNS record enumeration + email/DNS security posture analysis (custom detection logic)."""
from __future__ import annotations

import asyncio
import re

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding, registrable_domain
from app.network import dns_utils

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]


def analyse_spf(txt_records: list[str]) -> list[tuple[str, str, str]]:
    """Return (severity, title, detail) issues for SPF."""
    spf = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if not spf:
        return [("medium", "SPF record missing", "No v=spf1 TXT record: anyone can send mail claiming to be this domain.")]
    issues = []
    if len(spf) > 1:
        issues.append(("medium", "Multiple SPF records", "RFC 7208 allows one SPF record; multiple records cause a permerror."))
    rec = spf[0].lower()
    if re.search(r"(^|\s)\+?all(\s|$)", rec) and "-all" not in rec and "~all" not in rec and "?all" not in rec:
        issues.append(("high", "SPF allows all senders (+all)", f"Record '{spf[0]}' authorises every host on the internet."))
    elif "?all" in rec:
        issues.append(("low", "SPF neutral policy (?all)", f"Record '{spf[0]}' gives no protection against spoofing."))
    lookups = len(re.findall(r"\b(include:|a:|mx:|ptr:|exists:|redirect=)|\b(a|mx|ptr)\b", rec))
    if lookups > 10:
        issues.append(("low", "SPF exceeds 10 DNS lookups", f"{lookups} lookup mechanisms: receivers will permerror."))
    return issues


def analyse_dmarc(txt_records: list[str]) -> list[tuple[str, str, str]]:
    dmarc = [t for t in txt_records if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        return [("medium", "DMARC record missing", "No _dmarc TXT record: spoofed mail is not rejected or reported.")]
    rec = dmarc[0].lower().replace(" ", "")
    m = re.search(r"p=(\w+)", rec)
    policy = m.group(1) if m else "none"
    issues = []
    if policy == "none":
        issues.append(("low", "DMARC policy is 'none' (monitor only)", f"Record: {dmarc[0]}"))
    pct = re.search(r"pct=(\d+)", rec)
    if pct and int(pct.group(1)) < 100:
        issues.append(("low", "DMARC applies to a subset of mail", f"pct={pct.group(1)} in {dmarc[0]}"))
    return issues


class DNSEnumerationModule(AssessmentModule):
    name = "passive.dns"
    title = "DNS Enumeration & Email Security"
    phase = "passive"
    description = "A/AAAA/MX/NS/TXT/SOA/CAA records, SPF/DMARC/CAA analysis, zone transfer test (active mode)."

    def available(self, ctx):
        return True, ""   # resolution is needed by every mode

    async def run(self, ctx: AssessmentContext) -> int:
        resolver = dns_utils.make_resolver(ctx.timeout / 2)
        count = 0
        names = sorted(ctx.kb.domains | ctx.kb.hosts)
        for name in names:
            ctx.check_cancel()
            results = await asyncio.gather(*(dns_utils.query(resolver, name, t) for t in RECORD_TYPES))
            by_type = dict(zip(RECORD_TYPES, results))
            for rtype, res in by_type.items():
                for value in res.records:
                    ctx.db.add_dns_record(ctx.assessment_id, name, rtype, value)
                    count += 1
            ips = by_type["A"].records + by_type["AAAA"].records
            if ips:
                ctx.add_host_ips(name, ips)
                for ip in ips:
                    ctx.db.add_relationship(ctx.assessment_id, "host", name, "resolves_to", "ip", ip)
            if name in ctx.kb.domains:
                ctx.db.add_domain(ctx.assessment_id, name, "target")
                ctx.asset("domain", name, ", ".join(ips))
                await self._posture(ctx, resolver, name, by_type)
            elif name != "":
                ctx.db.add_subdomain(ctx.assessment_id, registrable_domain(name), name, "target", ips,
                                     by_type["CNAME"].records[0].rstrip(".") if by_type["CNAME"].records else "")
            ctx.log(f"DNS {name}: {sum(len(r.records) for r in results)} record(s)", module=self.name)
        return count

    async def _posture(self, ctx: AssessmentContext, resolver, domain: str, by_type: dict) -> None:
        dmarc = await dns_utils.query(resolver, f"_dmarc.{domain}", "TXT")
        has_mx = bool(by_type["MX"].records)
        issues = analyse_spf(by_type["TXT"].records) + analyse_dmarc(dmarc.records)
        for sev, title, detail in issues:
            if not has_mx and sev in ("medium", "high"):
                sev = "low"   # domains that do not send mail are lower risk, but still spoofable
            ctx.report(Finding(title=title, severity=sev, asset=domain, source=self.name, category="Email security",
                               description=detail, confidence=0.95,
                               remediation="Publish SPF ending in -all and a DMARC policy of quarantine/reject.",
                               evidence=[("dns", "TXT " + " | ".join(by_type["TXT"].records)[:2000]),
                                         ("dns", "_dmarc TXT " + " | ".join(dmarc.records))]))
        if not by_type["CAA"].records:
            ctx.report(Finding(title="No CAA record", severity="info", asset=domain, source=self.name, category="DNS",
                               description="Any certificate authority may issue certificates for this domain.",
                               remediation="Publish CAA records listing the CAs you use.", confidence=0.95))
        dnskey = await dns_utils.query(resolver, domain, "DNSKEY")
        if not dnskey.records:
            ctx.report(Finding(title="DNSSEC not enabled", severity="info", asset=domain, source=self.name, category="DNS",
                               description="No DNSKEY records: responses for this zone cannot be validated.",
                               remediation="Enable DNSSEC signing at the DNS provider and publish DS at the registrar.",
                               confidence=0.9))
        # Zone transfer is an active test: only against authorised targets in active/hybrid mode
        if ctx.active_allowed and by_type["NS"].records:
            for ns in by_type["NS"].records:
                ns_ips = (await dns_utils.query(resolver, ns.rstrip("."), "A")).records
                for ns_ip in ns_ips[:1]:
                    names = await asyncio.to_thread(dns_utils.try_zone_transfer, ns_ip, domain, ctx.timeout)
                    if names:
                        ctx.report(Finding(
                            title="DNS zone transfer (AXFR) allowed", severity="high", asset=domain, source=self.name,
                            category="A05 Security Misconfiguration", confidence=1.0, cwe="CWE-200",
                            description=f"Nameserver {ns} returned the full zone ({len(names)} names).",
                            remediation="Restrict AXFR to secondary nameservers by IP / TSIG.",
                            evidence=[("axfr", "\n".join(names[:200]))]))
                        for n in names:
                            if n.endswith(domain) and n != domain:
                                ctx.db.add_subdomain(ctx.assessment_id, domain, n, "axfr")
                                ctx.kb.hosts.add(n)
