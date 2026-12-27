"""ReconX Evidence-Based Risk Scoring.

finding risk (0-10) = impact × confidence factor × exposure factor × exploitability factor × evidence factor

* impact            CVSS base score if known, else severity weight (critical 9.5 … low 2.5, info 0)
* confidence factor 0.5 + 0.5 × confidence           (unverified indicators count, but less)
* exposure factor   internet-facing 1.0, CDN-fronted 0.85, private address 0.5, offline file 0.7
* exploitability    × 1.3 if in CISA KEV; × (1 + EPSS) otherwise
* evidence factor   1 + 0.05 per independent source/evidence item beyond the first (max +20 %)

asset risk   = max(finding risk) + 0.1 × Σ(other finding risks), capped at 10
overall risk = 0-100: 60 % driven by the worst finding, 40 % by accumulated volume (saturating)
"""
from __future__ import annotations

import ipaddress
import math
import re

from app.core.models import SEVERITY_WEIGHT

# RFC 1918, CGNAT, loopback, link-local, ULA: not reachable from the internet
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                   "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
RATINGS = [(80, "Critical"), (60, "High"), (35, "Medium"), (10, "Low"), (0, "Minimal")]


def exposure_factor(asset: str, cdn_hosts: set[str] | None = None) -> float:
    if asset.startswith("binary:"):
        return 0.7
    host = re.sub(r"^[a-z]+://", "", asset).split("/")[0]
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    host = host.strip("[]")
    try:
        addr = ipaddress.ip_address(host)
        if any(addr in n for n in INTERNAL_NETS if n.version == addr.version):
            return 0.5
    except ValueError:
        pass
    if cdn_hosts and host in cdn_hosts:
        return 0.85
    return 1.0


def finding_risk(severity: str, cvss: float | None, confidence: float, asset: str, tags: str = "",
                 n_sources: int = 1, n_evidence: int = 1, cdn_hosts: set[str] | None = None) -> float:
    impact = cvss if cvss is not None else SEVERITY_WEIGHT.get(severity, 0.0)
    if impact <= 0:
        return 0.0
    conf = 0.5 + 0.5 * max(0.0, min(1.0, confidence))
    exposure = exposure_factor(asset, cdn_hosts)
    if "kev" in (tags or "").split(","):
        exploit = 1.3
    else:
        m = re.search(r"epss:([\d.]+)", tags or "")
        exploit = 1 + float(m.group(1)) if m else 1.0
    evidence = 1 + min(0.2, 0.05 * max(0, n_sources + n_evidence - 2))
    return round(min(10.0, impact * conf * exposure * exploit * evidence), 2)


def asset_risk(risks: list[float]) -> float:
    if not risks:
        return 0.0
    r = sorted(risks, reverse=True)
    return round(min(10.0, r[0] + 0.1 * sum(r[1:])), 2)


def overall_risk(risks: list[float]) -> tuple[float, str]:
    if not risks:
        return 0.0, "Minimal"
    worst = max(risks)
    volume = 1 - math.exp(-sum(risks) / 30)
    score = round(min(100.0, worst * 6 + 40 * volume), 1)
    rating = next(label for threshold, label in RATINGS if score >= threshold)
    return score, rating
