"""HTTP probing, technology fingerprinting and security header / cookie analysis."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from app.core.engine import AssessmentContext, AssessmentModule, gather_limited
from app.core.models import Finding
from app.reconnaissance.active.tech_fingerprint import fingerprint
from app.network.service_fingerprint import HTTP_LIKE

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# header -> (severity, title, remediation, weight in the 100-point header score)
SECURITY_HEADERS = {
    "strict-transport-security": ("low", "HSTS header missing",
                                  "Send Strict-Transport-Security: max-age=31536000; includeSubDomains", 25),
    "content-security-policy": ("low", "Content-Security-Policy header missing",
                                "Define a restrictive CSP (default-src 'self'; object-src 'none'; frame-ancestors 'self').", 25),
    "x-frame-options": ("low", "Clickjacking protection missing (X-Frame-Options / frame-ancestors)",
                        "Send X-Frame-Options: DENY or CSP frame-ancestors 'self'.", 15),
    "x-content-type-options": ("low", "X-Content-Type-Options header missing",
                               "Send X-Content-Type-Options: nosniff.", 15),
    "referrer-policy": ("info", "Referrer-Policy header missing",
                        "Send Referrer-Policy: strict-origin-when-cross-origin.", 10),
    "permissions-policy": ("info", "Permissions-Policy header missing",
                           "Send a Permissions-Policy restricting camera, microphone, geolocation, etc.", 10),
}


def analyse_headers(url: str, headers: dict[str, str]) -> tuple[int, list[tuple[str, str, str, str]]]:
    """Return (score 0-100, issues[(severity, title, detail, remediation)])."""
    h = {k.lower(): v for k, v in headers.items()}
    https = url.startswith("https://")
    score = 100
    issues = []
    csp = h.get("content-security-policy", "")
    for name, (sev, title, fix, weight) in SECURITY_HEADERS.items():
        present = name in h
        if name == "strict-transport-security" and not https:
            continue
        if name == "x-frame-options" and "frame-ancestors" in csp.lower():
            present = True
        if not present:
            score -= weight
            issues.append((sev, title, f"Response from {url} has no {name} header.", fix))
    if https and "strict-transport-security" in h:
        m = re.search(r"max-age=(\d+)", h["strict-transport-security"])
        if m and int(m.group(1)) < 15552000:
            issues.append(("info", "HSTS max-age is short", f"max-age={m.group(1)} (< 180 days)", "Use max-age >= 31536000."))
    if csp:
        weak = [d for d in ("'unsafe-inline'", "'unsafe-eval'", " * ", "data:") if d in f" {csp} "]
        if weak:
            issues.append(("low", "Weak Content-Security-Policy", f"CSP contains {', '.join(weak)}: {csp[:300]}",
                           "Remove unsafe-inline/unsafe-eval and wildcard sources; use nonces or hashes."))
    server = h.get("server", "")
    if re.search(r"\d+\.\d+", server):
        issues.append(("low", "Server version disclosure", f"Server: {server}",
                       "Hide version numbers (server_tokens off / ServerTokens Prod)."))
    for leak in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if leak in h:
            issues.append(("low", f"Technology disclosure via {leak} header", f"{leak}: {h[leak]}",
                           f"Remove the {leak} header."))
    return max(score, 0), issues


def analyse_cookies(url: str, set_cookie_headers: list[str]) -> list[tuple[str, str, str, str]]:
    issues = []
    https = url.startswith("https://")
    for raw in set_cookie_headers:
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        session_like = bool(re.search(r"sess|auth|token|jwt|sid|login", name, re.I))
        missing = []
        if https and "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low and session_like:
            missing.append("HttpOnly")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            sev = "medium" if session_like and ("HttpOnly" in missing or "Secure" in missing) else "low"
            issues.append((sev, f"Cookie '{name}' missing {', '.join(missing)} flag(s)", raw[:300],
                           "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."))
    return issues


class HTTPProbeModule(AssessmentModule):
    name = "active.http"
    title = "HTTP Probing & Fingerprinting"
    phase = "active"
    description = "Probes web services, captures titles/headers, fingerprints technologies, audits security headers & cookies."

    def build_urls(self, ctx: AssessmentContext) -> list[str]:
        urls: set[str] = set()
        web_ports: dict[str, set[tuple[int, bool]]] = {}
        for s in ctx.kb.services:
            svc = (s.get("service") or "").lower()
            if "http" in svc or s["port"] in HTTP_LIKE:
                tls = "https" in svc or s.get("tunnel") == "ssl" or s["port"] in (443, 8443, 9443, 4443, 7443)
                web_ports.setdefault(s["ip"], set()).add((s["port"], tls))
        scanned = bool(ctx.kb.services) or "active.ports" in ctx.enabled_modules
        hosts = [h for h in ctx.kb.hosts if ctx.kb.host_ips.get(h) and ctx.scope.host_in_scope(h)]
        for host in hosts:
            ports = set()
            for ip in ctx.kb.host_ips[host]:
                ports |= web_ports.get(ip, set())
            if not ports and not scanned:
                ports = {(80, False), (443, True)}
            for port, tls in ports:
                urls.add(_url(host, port, tls))
        for ip, ports in web_ports.items():   # IPs with no known hostname
            if not any(ip in ctx.kb.host_ips.get(h, ()) for h in hosts):
                for port, tls in ports:
                    urls.add(_url(ip, port, tls))
        for t in ctx.targets:
            if t["type"] in ("url", "api"):
                urls.add(t["value"])
        return sorted(u for u in urls if ctx.scope.url_in_scope(u))

    async def run(self, ctx: AssessmentContext) -> int:
        urls = self.build_urls(ctx)
        ctx.log(f"Probing {len(urls)} URL(s)", module=self.name)
        header_issues: dict[tuple[str, str], dict] = {}
        results = await gather_limited(int(ctx.config.get("scan.http_concurrency", 15)),
                                       [self._probe(ctx, u, header_issues) for u in urls])
        alive = sum(1 for r in results if r is True)
        # one finding per (host, issue), listing every affected URL: avoids flooding the report
        for (host, title), info in header_issues.items():
            ctx.report(Finding(title=title, severity=info["severity"], asset=host, source=self.name,
                               category="A05 Security Misconfiguration", confidence=0.95, cwe="CWE-693",
                               description=info["detail"], remediation=info["fix"],
                               evidence=[("affected_urls", "\n".join(sorted(set(info["urls"]))[:50]))]))
        return alive

    async def _probe(self, ctx: AssessmentContext, url: str, header_issues: dict) -> bool:
        r = await ctx.fetch("GET", url)
        if r is None:
            return False
        body = r.text[:500_000] if "text" in r.headers.get("content-type", "") or not r.headers.get("content-type") else ""
        title = ""
        m = TITLE_RE.search(body)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:200]
        headers = dict(r.headers)
        set_cookies = r.headers.get_list("set-cookie")
        techs = fingerprint(headers, body, "; ".join(set_cookies))
        score, issues = analyse_headers(str(r.url), headers)
        issues += analyse_cookies(str(r.url), set_cookies)
        host = urlparse(url).hostname or ""
        ip = next(iter(ctx.kb.host_ips.get(host, [])), host)
        ctx.db.upsert_web_endpoint(ctx.assessment_id, url, host=host, ip=ip, status=r.status_code, title=title,
                                   server=r.headers.get("server", ""), content_type=r.headers.get("content-type", ""),
                                   length=len(r.content), final_url=str(r.url), headers_json=headers,
                                   technologies_json=techs, header_score=score)
        ctx.db.add_relationship(ctx.assessment_id, "host", host, "serves", "url", url)
        ctx.kb.web.append({"url": url, "final_url": str(r.url), "status": r.status_code, "title": title,
                           "headers": headers, "body": body, "technologies": techs, "host": host})
        for t in techs:
            label = f"{t['name']} {t['version']}".strip()
            ctx.kb.technologies[url].add(label)
            ctx.db.add_relationship(ctx.assessment_id, "url", url, "uses", "technology", label)
            if t["version"]:
                ctx.kb.components.append({"name": t["name"], "version": t["version"], "ecosystem": t["ecosystem"],
                                          "package": t["package"], "cpe": t["cpe"], "asset": url,
                                          "source": "fingerprint", "evidence": t["evidence"]})
        ctx.asset("web", url, f"[{r.status_code}] {title} — {', '.join(sorted(ctx.kb.technologies[url]))}")
        if str(r.url).startswith("http://") and r.status_code < 400:
            issues.append(("medium", "HTTP served without redirect to HTTPS",
                           "Content is served over clear-text HTTP; credentials and session tokens can be intercepted.",
                           "Redirect all HTTP traffic to HTTPS and enable HSTS."))
        for sev, title_, detail, fix in issues:
            entry = header_issues.setdefault((host, title_), {"severity": sev, "fix": fix, "detail": detail, "urls": []})
            entry["urls"].append(str(r.url))
        return True


def _url(host: str, port: int, tls: bool) -> str:
    scheme = "https" if tls else "http"
    default = (tls and port == 443) or (not tls and port == 80)
    h = f"[{host}]" if ":" in host else host
    return f"{scheme}://{h}/" if default else f"{scheme}://{h}:{port}/"
