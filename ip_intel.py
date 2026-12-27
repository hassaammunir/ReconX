"""IP intelligence: reverse DNS, ASN / prefix / country (Team Cymru DNS service), hosting classification."""
from __future__ import annotations

import ipaddress

from app.core.engine import AssessmentContext, AssessmentModule, gather_limited
from app.network import dns_utils

HOSTING_KEYWORDS = {
    "cloudflare": "CDN", "akamai": "CDN", "fastly": "CDN", "incapsula": "CDN", "edgecast": "CDN",
    "amazon": "Cloud", "aws": "Cloud", "google": "Cloud", "microsoft": "Cloud", "azure": "Cloud",
    "digitalocean": "Cloud", "linode": "Cloud", "akamai connected": "Cloud", "ovh": "Hosting",
    "hetzner": "Hosting", "oracle": "Cloud", "alibaba": "Cloud", "vultr": "Cloud", "contabo": "Hosting",
}


def classify_hosting(org: str) -> str:
    low = org.lower()
    for k, v in HOSTING_KEYWORDS.items():
        if k in low:
            return v
    return "Self-hosted / ISP"


def cymru_origin_name(ip: str) -> str | None:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


class IPIntelligenceModule(AssessmentModule):
    name = "passive.ipintel"
    title = "IP & ASN Intelligence"
    phase = "passive"
    description = "PTR, ASN, BGP prefix, country and hosting-provider classification for every discovered IP."

    def available(self, ctx):
        return (True, "") if ctx.kb.ips else (False, "no IP addresses discovered")

    async def run(self, ctx: AssessmentContext) -> int:
        resolver = dns_utils.make_resolver(ctx.timeout / 2)
        ips = sorted(ctx.kb.ips)
        hosts_by_ip: dict[str, set[str]] = {}
        for host, addrs in ctx.kb.host_ips.items():
            for a in addrs:
                hosts_by_ip.setdefault(a, set()).add(host)
        as_names: dict[str, str] = {}

        async def one(ip: str):
            try:
                if ipaddress.ip_address(ip).is_private:
                    ctx.db.upsert_ip(ctx.assessment_id, ip, asn_org="private address space",
                                     hostnames=",".join(sorted(hosts_by_ip.get(ip, []))))
                    return
            except ValueError:
                return
            ptr = await dns_utils.reverse_lookup(resolver, ip)
            origin = await dns_utils.query(resolver, cymru_origin_name(ip), "TXT")
            asn = cidr = country = org = ""
            if origin.records:
                parts = [p.strip() for p in origin.records[0].split("|")]
                asn, cidr, country = (parts + ["", "", ""])[:3]
                asn = asn.split()[0] if asn else ""
            if asn:
                if asn not in as_names:
                    as_rec = await dns_utils.query(resolver, f"AS{asn}.asn.cymru.com", "TXT")
                    as_names[asn] = as_rec.records[0].split("|")[-1].strip() if as_rec.records else ""
                org = as_names[asn]
            ctx.db.upsert_ip(ctx.assessment_id, ip, ptr=ptr, asn=f"AS{asn}" if asn else "", asn_org=org, cidr=cidr,
                             country=country, hostnames=",".join(sorted(hosts_by_ip.get(ip, []))))
            if asn:
                ctx.db.add_relationship(ctx.assessment_id, "ip", ip, "announced_by", "asn", f"AS{asn} {org[:40]}")
            ctx.asset("ip", ip, f"{ptr} AS{asn} {org} [{classify_hosting(org)}]")

        await gather_limited(min(ctx.concurrency, 20), [one(ip) for ip in ips])
        ctx.log(f"Enriched {len(ips)} IP address(es)", module=self.name)
        return len(ips)
