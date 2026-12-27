"""Async DNS helpers on top of dnspython."""
from __future__ import annotations

import asyncio
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

import dns.asyncresolver
import dns.exception
import dns.message
import dns.query
import dns.resolver
import dns.reversename
import dns.zone

log = logging.getLogger("reconx.dns")

PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


_healthy: list[str] | None = None
_healthy_lock = threading.Lock()


def healthy_nameservers() -> list[str]:
    """System resolvers that actually answer (dead VPN/DHCP leftovers are dropped), then public fallbacks.

    Probed once per process: a dead first nameserver would otherwise eat the whole lifetime of every query.
    """
    global _healthy
    with _healthy_lock:
        if _healthy is not None:
            return _healthy
        try:
            system = list(dns.resolver.Resolver().nameservers)
        except dns.resolver.NoResolverConfiguration:
            system = []
        candidates = list(dict.fromkeys(system + PUBLIC_RESOLVERS))
        q = dns.message.make_query("example.com", "A")

        def probe(ns: str) -> bool:
            try:
                dns.query.udp(q, ns, timeout=1.5)
                return True
            except Exception:
                return False

        with ThreadPoolExecutor(max_workers=len(candidates) or 1) as ex:
            alive = [ns for ns, ok in zip(candidates, ex.map(probe, candidates)) if ok]
        dead = [ns for ns in candidates if ns not in alive]
        if dead:
            log.warning("DNS: ignoring unresponsive nameserver(s) %s", ", ".join(dead))
        _healthy = alive or PUBLIC_RESOLVERS
        log.info("DNS: using nameservers %s", ", ".join(_healthy))
        return _healthy


def make_resolver(timeout: float = 4.0, nameservers: list[str] | None = None) -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers = nameservers or healthy_nameservers()
    r.timeout = min(timeout, 3.0)
    r.lifetime = r.timeout * min(len(r.nameservers), 3) + 1
    return r


class DNSResult:
    __slots__ = ("records", "nxdomain")

    def __init__(self, records: list[str], nxdomain: bool = False):
        self.records = records
        self.nxdomain = nxdomain


async def query(resolver, name: str, rtype: str) -> DNSResult:
    try:
        ans = await resolver.resolve(name, rtype, raise_on_no_answer=False)
        return DNSResult([r.to_text().strip('"') if rtype != "TXT" else _txt(r) for r in ans] if ans.rrset else [])
    except dns.resolver.NXDOMAIN:
        return DNSResult([], nxdomain=True)
    except (dns.exception.DNSException, OSError) as e:
        log.debug("dns %s %s: %s", name, rtype, e)
        return DNSResult([])


def _txt(r) -> str:
    return b"".join(r.strings).decode(errors="replace")


async def resolve_host(resolver, host: str) -> tuple[list[str], str, bool]:
    """Returns (ips, cname, nxdomain)."""
    a, aaaa, cname = await asyncio.gather(query(resolver, host, "A"), query(resolver, host, "AAAA"),
                                          query(resolver, host, "CNAME"))
    return a.records + aaaa.records, (cname.records[0].rstrip(".") if cname.records else ""), a.nxdomain


async def reverse_lookup(resolver, ip: str) -> str:
    try:
        rev = dns.reversename.from_address(ip)
        res = await query(resolver, str(rev), "PTR")
        return res.records[0].rstrip(".") if res.records else ""
    except Exception:
        return ""


def try_zone_transfer(nameserver_ip: str, domain: str, timeout: float = 6.0) -> list[str]:
    """Attempt AXFR. Returns record names on success (i.e. a misconfiguration), else []."""
    try:
        z = dns.zone.from_xfr(dns.query.xfr(nameserver_ip, domain, timeout=timeout, lifetime=timeout * 2))
        return sorted({f"{n}.{domain}".replace("@.", "") for n in z.nodes.keys()})
    except Exception as e:
        log.debug("AXFR %s@%s refused: %s", domain, nameserver_ip, e)
        return []
