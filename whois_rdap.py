"""Domain registration intelligence via RDAP (the structured, JSON successor to WHOIS)."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

import httpx

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding

log = logging.getLogger("reconx.rdap")


def parse_rdap_domain(data: dict) -> dict:
    out = {"handle": data.get("handle", ""), "status": data.get("status", []), "nameservers": [], "events": {},
           "registrar": "", "registrant": ""}
    for ev in data.get("events", []):
        out["events"][ev.get("eventAction", "")] = ev.get("eventDate", "")
    out["nameservers"] = [ns.get("ldhName", "").lower() for ns in data.get("nameservers", [])]
    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        name = _vcard_name(ent)
        if "registrar" in roles:
            out["registrar"] = name
        elif "registrant" in roles:
            out["registrant"] = name
    out["dnssec"] = bool(data.get("secureDNS", {}).get("delegationSigned"))
    return out


def _vcard_name(entity: dict) -> str:
    try:
        for item in entity["vcardArray"][1]:
            if item[0] == "fn":
                return item[3]
    except (KeyError, IndexError, TypeError):
        pass
    return entity.get("handle", "")


class WhoisModule(AssessmentModule):
    name = "passive.whois"
    title = "WHOIS / RDAP Registration"
    phase = "passive"
    description = "Registrar, lifecycle dates, status flags and nameservers for each domain via RDAP."

    def available(self, ctx):
        if ctx.mode == "active":
            return False, "passive sources disabled in active-only mode"
        return (True, "") if ctx.kb.domains else (False, "no domain targets")

    async def run(self, ctx: AssessmentContext) -> int:
        count = 0
        for domain in sorted(ctx.kb.domains):
            ctx.check_cancel()
            try:
                r = await ctx.http.get(f"https://rdap.org/domain/{domain}", timeout=httpx.Timeout(20))
                if r.status_code != 200:
                    ctx.log(f"RDAP {domain}: HTTP {r.status_code}", "warning", self.name)
                    continue
                info = parse_rdap_domain(r.json())
            except (httpx.HTTPError, ValueError) as e:
                ctx.log(f"RDAP {domain} failed: {e}", "warning", self.name)
                continue
            ctx.db.add_intel(ctx.assessment_id, "whois", domain, info, "rdap.org")
            count += 1
            expiry = info["events"].get("expiration")
            if expiry:
                try:
                    exp = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                    days = (exp - datetime.now(timezone.utc)).days
                    if days < 30:
                        ctx.report(Finding(
                            title="Domain registration expiring soon", severity="high" if days < 7 else "medium",
                            asset=domain, source=self.name, category="Asset management", confidence=0.95,
                            description=f"Registration expires {expiry} ({days} day(s)). An expired domain can be "
                                        f"re-registered by a third party.",
                            remediation="Renew the domain and enable auto-renew.", evidence=[("rdap", f"expiration={expiry}")]))
                except ValueError:
                    pass
            statuses = " ".join(info["status"]).lower()
            if "transfer prohibited" not in statuses and "clienttransferprohibited" not in statuses.replace(" ", ""):
                ctx.report(Finding(title="Registrar transfer lock not set", severity="low", asset=domain,
                                   source=self.name, category="Asset management", confidence=0.7,
                                   description=f"RDAP status flags: {info['status']}",
                                   remediation="Ask the registrar to enable clientTransferProhibited."))
            ctx.log(f"RDAP {domain}: registrar={info['registrar']} expires={expiry}", module=self.name)
        return count
