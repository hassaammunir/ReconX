"""Assessment engine primitives: context shared by modules, scope guard, rate limiter, module base class."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from app.core.configuration import Configuration
from app.core.models import Finding, TargetType, registrable_domain
from app.database.db import Database

log = logging.getLogger("reconx.engine")


class AssessmentCancelled(Exception):
    pass


class RateLimiter:
    """Async token bucket: at most ``rate`` acquisitions per second."""

    def __init__(self, rate: float):
        self.rate = max(rate, 0.1)
        self.tokens = self.rate
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self.lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.rate, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


class Scope:
    """Decides whether an asset may be actively tested.

    In scope: registered domains and anything beneath them, registered IPs/CIDRs, hosts of registered URLs,
    and IPs that in-scope hostnames resolve to. Anything else (third-party CDNs, domains referenced from JS)
    is recorded but never actively probed.
    """

    def __init__(self, targets: list[dict]):
        self.domains: set[str] = set()
        self.hosts: set[str] = set()
        self.networks: list[ipaddress._BaseNetwork] = []
        self.resolved_ips: set[str] = set()
        for t in targets:
            ttype, value = t["type"], t["value"]
            if ttype in (TargetType.DOMAIN, TargetType.SUBDOMAIN):
                self.domains.add(value)
            elif ttype in (TargetType.URL, TargetType.API):
                host = urlparse(value).hostname or ""
                self.hosts.add(host)
            elif ttype == TargetType.IP:
                self.networks.append(ipaddress.ip_network(value))
            elif ttype == TargetType.CIDR:
                self.networks.append(ipaddress.ip_network(value, strict=False))

    def host_in_scope(self, host: str) -> bool:
        host = (host or "").lower().strip(".")
        if not host:
            return False
        if host in self.hosts:          # hosts of registered URLs (may be IPs)
            return True
        try:
            ip = ipaddress.ip_address(host)
            return self.ip_in_scope(str(ip))
        except ValueError:
            pass
        if host in self.hosts:
            return True
        return any(host == d or host.endswith("." + d) for d in self.domains)

    def ip_in_scope(self, ip: str) -> bool:
        if ip in self.resolved_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.networks)

    def url_in_scope(self, url: str) -> bool:
        return self.host_in_scope(urlparse(url).hostname or "")

    def add_resolution(self, host: str, ips: list[str]) -> None:
        if self.host_in_scope(host):
            self.resolved_ips.update(ips)


@dataclass
class Knowledge:
    """In-memory working set built up as modules run (also persisted to the DB)."""

    domains: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)                 # all in-scope hostnames
    host_ips: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    ips: set[str] = field(default_factory=set)
    services: list[dict] = field(default_factory=list)           # {ip, port, service, product, version, tunnel}
    web: list[dict] = field(default_factory=list)                # probed HTTP endpoints
    urls: set[str] = field(default_factory=set)                  # crawled / historical / JS-discovered URLs
    technologies: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # url -> {"nginx/1.18"}
    components: list[dict] = field(default_factory=list)         # {name, version, ecosystem, asset, source}


class AssessmentContext:
    def __init__(self, *, db: Database, config: Configuration, assessment_id: int, project_id: int, mode: str,
                 targets: list[dict], modules: list[str], emit: Callable[[dict], None] | None = None):
        self.db = db
        self.config = config
        self.assessment_id = assessment_id
        self.project_id = project_id
        self.mode = mode
        self.targets = targets
        self.enabled_modules = set(modules)
        self.scope = Scope(targets)
        self.kb = Knowledge()
        self._emit = emit or (lambda e: None)
        self.cancel_event = asyncio.Event()
        self.timeout = float(config.get("scan.timeout", 8))
        self.concurrency = int(config.get("scan.concurrency", 50))
        self.limiter = RateLimiter(float(config.get("scan.rate_limit_per_sec", 20)))
        self.http: httpx.AsyncClient | None = None
        self.finding_count = 0

        for t in targets:
            if t["type"] in (TargetType.DOMAIN, TargetType.SUBDOMAIN):
                self.kb.domains.add(registrable_domain(t["value"]))
                self.kb.hosts.add(t["value"])
            elif t["type"] in (TargetType.URL, TargetType.API):
                self.kb.urls.add(t["value"])
                host = urlparse(t["value"]).hostname
                if host:
                    self.kb.hosts.add(host)
            elif t["type"] == TargetType.IP:
                self.kb.ips.add(t["value"])
            elif t["type"] == TargetType.CIDR:
                net = ipaddress.ip_network(t["value"], strict=False)
                if net.num_addresses <= 1024:
                    self.kb.ips.update(str(h) for h in (net.hosts() if net.num_addresses > 2 else net))
                else:
                    log.warning("CIDR %s larger than /22: only the first 1024 addresses are scanned", net)
                    for i, h in enumerate(net.hosts()):
                        if i >= 1024:
                            break
                        self.kb.ips.add(str(h))

    # ------------------------------------------------------------- events
    def emit(self, event: dict) -> None:
        event.setdefault("assessment_id", self.assessment_id)
        try:
            self._emit(event)
        except Exception:
            log.exception("event listener failed")

    def log(self, message: str, level: str = "info", module: str = "") -> None:
        getattr(log, level if level in ("debug", "info", "warning", "error") else "info")(message)
        self.emit({"type": "log", "level": level, "module": module, "message": message})

    def asset(self, kind: str, value: str, detail: str = "") -> None:
        self.emit({"type": "asset", "kind": kind, "value": value, "detail": detail})

    def report(self, finding: Finding) -> None:
        self.db.save_finding(self.assessment_id, finding)
        self.finding_count += 1
        self.emit({"type": "finding", "title": finding.title, "severity": finding.severity,
                   "asset": finding.asset, "source": finding.source, "confidence": finding.confidence})

    def check_cancel(self) -> None:
        if self.cancel_event.is_set():
            raise AssessmentCancelled()

    @property
    def active_allowed(self) -> bool:
        return self.mode in ("active", "hybrid")

    # ----------------------------------------------------------- helpers
    def add_host_ips(self, host: str, ips: list[str]) -> None:
        host = host.lower()
        self.kb.host_ips[host].update(ips)
        self.scope.add_resolution(host, ips)
        if self.scope.host_in_scope(host):
            self.kb.hosts.add(host)
            self.kb.ips.update(ips)

    async def fetch(self, method: str, url: str, **kw) -> httpx.Response | None:
        """Rate-limited, scope-checked HTTP request. Returns None on network errors."""
        if not self.scope.url_in_scope(url):
            log.debug("out of scope, not requesting %s", url)
            return None
        self.check_cancel()
        await self.limiter.acquire()
        try:
            return await self.http.request(method, url, **kw)
        except (httpx.HTTPError, ValueError, OSError) as e:
            log.debug("request failed %s %s: %s", method, url, e)
            return None


def make_http_client(config: Configuration, verify: bool | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(float(config.get("scan.timeout", 8))),
        verify=bool(config.get("scan.verify_tls", False)) if verify is None else verify,
        follow_redirects=bool(config.get("scan.follow_redirects", True)),
        headers={"User-Agent": config.get("general.user_agent", "ReconX/1.0")},
        limits=httpx.Limits(max_connections=int(config.get("scan.http_concurrency", 15)) * 2),
    )


class AssessmentModule:
    """Base class for every pipeline stage."""

    name: str = "base"
    title: str = "Base module"
    phase: str = "passive"        # passive | active | analysis
    description: str = ""
    default_enabled: bool = True

    def available(self, ctx: AssessmentContext) -> tuple[bool, str]:
        if self.phase == "active" and not ctx.active_allowed:
            return False, "active testing not enabled for this assessment"
        return True, ""

    async def run(self, ctx: AssessmentContext) -> int:   # returns number of items produced
        raise NotImplementedError


async def gather_limited(limit: int, coros: list, return_exceptions: bool = True) -> list[Any]:
    sem = asyncio.Semaphore(limit)

    async def wrap(c):
        async with sem:
            return await c

    return await asyncio.gather(*(wrap(c) for c in coros), return_exceptions=return_exceptions)
