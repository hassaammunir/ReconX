"""Port discovery and service identification: Nmap when installed, otherwise ReconX's async scanner."""
from __future__ import annotations

import asyncio
import ssl

from app.core.engine import AssessmentContext, AssessmentModule, gather_limited
from app.core.models import Finding
from app.integrations.nmap import nmap_scan
from app.network.service_fingerprint import (HTTP_LIKE, PROBES, RISKY_SERVICES, fingerprint_banner,
                                             ports_for_profile)


async def tcp_connect(ip: str, port: int, timeout: float) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def grab_banner(ip: str, port: int, timeout: float, host: str = "") -> str:
    probe = PROBES.get(port) or (PROBES[80] if port in HTTP_LIKE else None)
    use_tls = port in (443, 8443, 9443, 993, 995, 465, 4443, 7443)
    try:
        ctx = None
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=(host or None) if ctx else None), timeout)
        try:
            if probe:
                writer.write(probe.replace(b"{host}", (host or ip).encode()))
                await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout)
            return data.decode("latin-1", errors="replace")
        finally:
            writer.close()
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return ""


class PortScanModule(AssessmentModule):
    name = "active.ports"
    title = "Port & Service Discovery"
    phase = "active"
    description = "Open ports, service and version detection (Nmap -sV if installed, else built-in async scanner)."

    def available(self, ctx):
        ok, why = super().available(ctx)
        if not ok:
            return ok, why
        return (True, "") if self._targets(ctx) else (False, "no in-scope IP addresses")

    @staticmethod
    def _targets(ctx) -> list[str]:
        return sorted(ip for ip in ctx.kb.ips if ctx.scope.ip_in_scope(ip))

    async def run(self, ctx: AssessmentContext) -> int:
        ips = self._targets(ctx)
        ports = ports_for_profile(ctx.config.get("scan.port_profile"), ctx.config.get("scan.custom_ports", ""))
        nmap = ctx.config.tool_path("nmap")
        ip_hosts = {}
        for host, addrs in ctx.kb.host_ips.items():
            for a in addrs:
                ip_hosts.setdefault(a, host)

        if nmap:
            ctx.log(f"Nmap -sV: {len(ips)} host(s) × {len(ports)} port(s)", module=self.name)
            services = []
            for i in range(0, len(ips), 16):      # batches keep progress visible and cancellation responsive
                ctx.check_cancel()
                services += await nmap_scan(nmap, ips[i:i + 16], ports, version_detection=True)
                ctx.log(f"Nmap progress: {min(i + 16, len(ips))}/{len(ips)} host(s)", module=self.name)
            source = "nmap"
        else:
            ctx.log(f"Nmap not found: built-in scanner on {len(ips)} host(s) × {len(ports)} port(s)", "warning", self.name)
            services = await self._builtin(ctx, ips, ports, ip_hosts)
            source = "reconx-scanner"

        for s in services:
            if s.get("tunnel") == "ssl" and s["service"] == "http":
                s["service"] = "https"
            ctx.db.upsert_service(ctx.assessment_id, s["ip"], s["port"], s.get("protocol", "tcp"), service=s["service"],
                                  product=s["product"], version=s["version"], banner=s.get("banner", "")[:1000],
                                  cpe=s.get("cpe", ""), source=source)
            ctx.db.add_relationship(ctx.assessment_id, "ip", s["ip"], "exposes", "service", f"{s['ip']}:{s['port']}")
            ctx.kb.services.append(s)
            label = " ".join(filter(None, [s["service"], s["product"], s["version"]]))
            ctx.asset("service", f"{s['ip']}:{s['port']}", label)
            if s["product"] and s["version"]:
                ctx.kb.components.append({"name": s["product"], "version": s["version"], "ecosystem": "service",
                                          "asset": f"{s['ip']}:{s['port']}", "cpe": s.get("cpe", ""), "source": source})
            self._risk_checks(ctx, s, ip_hosts.get(s["ip"], ""))
        await self._unauth_checks(ctx, services)
        return len(services)

    async def _builtin(self, ctx, ips, ports, ip_hosts) -> list[dict]:
        pairs = [(ip, p) for ip in ips for p in ports]
        open_ports: list[tuple[str, int]] = []
        for i in range(0, len(pairs), 2000):
            ctx.check_cancel()
            chunk = pairs[i:i + 2000]
            res = await gather_limited(ctx.concurrency * 4, [tcp_connect(ip, p, min(ctx.timeout, 3)) for ip, p in chunk])
            open_ports += [pair for pair, ok in zip(chunk, res) if ok is True]
            ctx.emit({"type": "log", "level": "info", "module": self.name,
                      "message": f"Scanned {min(i + 2000, len(pairs))}/{len(pairs)} ports, {len(open_ports)} open"})
        banners = await gather_limited(ctx.concurrency, [grab_banner(ip, p, ctx.timeout, ip_hosts.get(ip, ""))
                                                         for ip, p in open_ports])
        out = []
        for (ip, port), banner in zip(open_ports, banners):
            banner = banner if isinstance(banner, str) else ""
            fp = fingerprint_banner(port, banner)
            out.append({"ip": ip, "port": port, "protocol": "tcp", **fp, "banner": banner.strip(), "cpe": ""})
        return out

    def _risk_checks(self, ctx, s: dict, host: str) -> None:
        if s["port"] in RISKY_SERVICES:
            sev, title, why = RISKY_SERVICES[s["port"]]
            ctx.report(Finding(title=title, severity=sev, asset=f"{s['ip']}:{s['port']}", source=self.name,
                               category="Network exposure", confidence=0.85, cwe="CWE-668",
                               description=f"{why} Detected: {s['service']} {s['product']} {s['version']}".strip()
                                           + (f" (host {host})" if host else ""),
                               remediation="Restrict the service with a firewall / security group to trusted networks "
                                           "or a VPN.",
                               evidence=[("service", f"{s['ip']}:{s['port']}/tcp open {s['service']} {s['product']} "
                                                     f"{s['version']}"), ("banner", s.get("banner", "")[:500])]))

    async def _unauth_checks(self, ctx, services: list[dict]) -> None:
        """Lightweight, read-only verification that a risky service accepts unauthenticated access."""
        for s in services:
            ip, port = s["ip"], s["port"]
            if port == 6379 or s["service"] == "redis":
                b = await grab_banner(ip, port, ctx.timeout)
                if "+PONG" in b:
                    ctx.report(Finding(title="Redis accepts unauthenticated commands", severity="critical",
                                       asset=f"{ip}:{port}", source=self.name, category="A07 Identification and Authentication Failures",
                                       confidence=0.98, cwe="CWE-306", description="PING returned +PONG without AUTH.",
                                       remediation="Set requirepass / ACLs and bind Redis to private interfaces.",
                                       evidence=[("response", b[:200])]))
            elif port == 21 or s["service"] == "ftp":
                if await self._ftp_anonymous(ip, port, ctx.timeout):
                    ctx.report(Finding(title="Anonymous FTP login allowed", severity="medium", asset=f"{ip}:{port}",
                                       source=self.name, category="A07 Identification and Authentication Failures",
                                       confidence=0.95, cwe="CWE-287",
                                       description="The server accepted USER anonymous.",
                                       remediation="Disable anonymous access unless intentionally public.",
                                       evidence=[("ftp", "USER anonymous -> 230 Login successful")]))
            elif port in (9200, 5984, 2375):
                b = await grab_banner(ip, port, ctx.timeout)
                if b.startswith("HTTP/1.") and " 200 " in b.split("\r\n", 1)[0]:
                    name = {9200: "Elasticsearch", 5984: "CouchDB", 2375: "Docker Engine API"}[port]
                    ctx.report(Finding(title=f"{name} accessible without authentication", severity="critical",
                                       asset=f"{ip}:{port}", source=self.name, confidence=0.95, cwe="CWE-306",
                                       category="A07 Identification and Authentication Failures",
                                       description=f"An unauthenticated GET to {name} returned HTTP 200 with service data.",
                                       remediation="Enable authentication and restrict network access.",
                                       evidence=[("response", b[:800])]))

    @staticmethod
    async def _ftp_anonymous(ip: str, port: int, timeout: float) -> bool:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            try:
                await asyncio.wait_for(reader.readline(), timeout)
                writer.write(b"USER anonymous\r\n")
                await writer.drain()
                r1 = await asyncio.wait_for(reader.readline(), timeout)
                if r1.startswith(b"331"):
                    writer.write(b"PASS reconx@example.com\r\n")
                    await writer.drain()
                    r1 = await asyncio.wait_for(reader.readline(), timeout)
                writer.write(b"QUIT\r\n")
                return r1.startswith(b"230")
            finally:
                writer.close()
        except (OSError, asyncio.TimeoutError):
            return False
