"""Shared data structures passed between engines."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_WEIGHT = {"info": 0.0, "low": 2.5, "medium": 5.0, "high": 7.5, "critical": 9.5}


class TargetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"
    API = "api"


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)


def classify_target(raw: str) -> tuple[TargetType, str] | None:
    """Detect what kind of asset a user-entered string is and normalise it."""
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    if "://" in value:
        parsed = urlparse(value)
        if not parsed.hostname:
            return None
        is_api = "/api" in parsed.path.lower() or parsed.hostname.startswith("api.")
        return (TargetType.API if is_api else TargetType.URL), value
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return TargetType.CIDR, str(net)
        return TargetType.IP, str(ipaddress.ip_address(value))
    except ValueError:
        pass
    value = value.lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    if _DOMAIN_RE.match(value):
        return (TargetType.SUBDOMAIN if value.count(".") >= 2 else TargetType.DOMAIN), value
    return None


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 without a public-suffix download (handles common 2-level TLDs)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    two_level = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "com.pk",
                 "edu.pk", "gov.pk", "org.pk", "com.br", "co.jp", "co.za", "com.cn", "com.tr", "com.sa"}
    if ".".join(parts[-2:]) in two_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@dataclass
class Finding:
    """A single security observation produced by any engine."""

    title: str
    severity: str
    asset: str
    source: str                      # module that produced it, e.g. "web.rules"
    category: str = "general"        # e.g. OWASP category or "dns", "tls"
    description: str = ""
    remediation: str = ""
    confidence: float = 0.7          # 0..1
    cve: str = ""
    cwe: str = ""
    cvss: float | None = None
    evidence: list[tuple[str, str]] = field(default_factory=list)   # (kind, content)
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.severity = self.severity.lower() if self.severity else "info"
        if self.severity not in SEVERITIES:
            self.severity = "info"
        self.confidence = max(0.0, min(1.0, float(self.confidence)))

    @property
    def fingerprint(self) -> str:
        """Stable identity used for de-duplication and cross-assessment diffing."""
        key = "|".join([self.cve or _norm_title(self.title), self.asset.lower().rstrip("/")])
        return hashlib.sha1(key.encode()).hexdigest()[:20]


def _norm_title(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()
