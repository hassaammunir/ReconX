"""Web vulnerability assessment: custom rules over every origin + injection indicator testing."""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from app.core.engine import AssessmentContext, AssessmentModule, gather_limited
from app.core.models import Finding
from app.vulnerability.detection.rules_engine import Rule, load_rules, looks_like_soft404

SQL_ERRORS = re.compile(
    r"You have an error in your SQL syntax|Warning: mysqli?_|MySqlException|valid MySQL result|"
    r"PostgreSQL.{0,40}ERROR|PG::SyntaxError|pg_query\(\)|ORA-0\d{4}|Oracle error|"
    r"Microsoft SQL Server|Unclosed quotation mark after the character string|ODBC SQL Server Driver|"
    r"SQLite3::|sqlite3\.OperationalError|SQLITE_ERROR|SQLSTATE\[|syntax error at or near|"
    r"quoted string not properly terminated", re.I)
REDIRECT_PARAMS = re.compile(r"^(url|uri|redirect|redirect_uri|redirect_url|return|returnto|return_url|next|goto|"
                             r"dest|destination|continue|target|rurl|out|view|to|link)$", re.I)


def origins_from(ctx: AssessmentContext) -> list[str]:
    seen = set()
    for w in ctx.kb.web:
        u = urlparse(w["final_url"] or w["url"])
        if ctx.scope.host_in_scope(u.hostname or ""):
            seen.add(f"{u.scheme}://{u.netloc}")
    return sorted(seen)


class WebRulesModule(AssessmentModule):
    name = "web.rules"
    title = "Custom Detection Rules (Web)"
    phase = "active"
    description = "ReconX YAML rule engine: exposures, misconfigurations, CORS, admin panels, debug modes, API docs."

    def available(self, ctx):
        ok, why = super().available(ctx)
        if not ok:
            return ok, why
        return (True, "") if ctx.kb.web else (False, "no live web endpoints")

    async def run(self, ctx: AssessmentContext) -> int:
        rules, errors = load_rules()
        for e in errors:
            ctx.log(f"rule error: {e}", "warning", self.name)
        request_rules = [r for r in rules if r.kind == "request"]
        passive_rules = [r for r in rules if r.kind == "passive"]
        hits = 0
        # passive rules on already-collected responses
        for w in ctx.kb.web:
            headers = {k.lower(): v for k, v in w["headers"].items()}
            headers["x-reconx-scheme"] = urlparse(w["final_url"] or w["url"]).scheme
            for rule in passive_rules:
                if rule.evaluate(w["status"], headers, w["body"]):
                    hits += 1
                    self._report(ctx, rule, w["final_url"] or w["url"], w["status"], w["body"], "passive")
        origins = origins_from(ctx)
        ctx.log(f"Running {len(request_rules)} request rule(s) against {len(origins)} origin(s); "
                f"{len(passive_rules)} passive rule(s) on {len(ctx.kb.web)} response(s)", module=self.name)
        results = await gather_limited(int(ctx.config.get("scan.http_concurrency", 15)),
                                       [self._origin(ctx, o, request_rules) for o in origins])
        return hits + sum(r for r in results if isinstance(r, int))

    async def _origin(self, ctx: AssessmentContext, origin: str, rules: list[Rule]) -> int:
        probe = await ctx.fetch("GET", f"{origin}/reconx-{secrets.token_hex(6)}.html", follow_redirects=False)
        base_body = probe.text if probe is not None else None
        base_status = probe.status_code if probe is not None else None
        hits = 0
        for rule in rules:
            for path in rule.paths:
                ctx.check_cancel()
                url = urljoin(origin + "/", path.lstrip("/"))
                r = await ctx.fetch(rule.method, url, headers=rule.headers, content=rule.body, follow_redirects=False)
                if r is None:
                    continue
                body = r.text[:300_000] if r.content else ""
                checks_200 = any(m.type == "status" and 200 in m.status for m in rule.matchers)
                if checks_200 and looks_like_soft404(body, base_body, r.status_code, base_status):
                    continue
                if rule.evaluate(r.status_code, dict(r.headers), body):
                    hits += 1
                    self._report(ctx, rule, url, r.status_code, body, f"{rule.method} {path} -> {r.status_code}",
                                 dict(r.headers))
                    break   # one hit per rule per origin is enough
        return hits

    def _report(self, ctx, rule: Rule, url: str, status: int, body: str, request: str, headers: dict | None = None):
        u = urlparse(url)
        asset = url if rule.kind == "request" else f"{u.scheme}://{u.netloc}{u.path or '/'}"
        evidence = [("request", f"{request}  ({url})"), ("match", rule.extract_evidence(body))]
        if headers:
            evidence.append(("response_headers", "\n".join(f"{k}: {v}" for k, v in list(headers.items())[:25])))
        ctx.report(Finding(title=rule.name, severity=rule.severity, asset=asset, source=self.name,
                           category=rule.category, cwe=rule.cwe, confidence=rule.confidence,
                           description=rule.description or f"Matched ReconX rule '{rule.id}'.",
                           remediation=rule.remediation, references=rule.references, evidence=evidence,
                           tags=["rule:" + rule.id, *rule.tags]))


class InjectionIndicatorModule(AssessmentModule):
    name = "web.injection"
    title = "Injection Indicators (SQLi / XSS / Redirect)"
    phase = "active"
    description = "Non-destructive probes on discovered parameters: SQL error-based indicators, reflected XSS canaries, open redirects."

    MAX_URLS = 60
    MAX_PARAMS = 8

    def available(self, ctx):
        ok, why = super().available(ctx)
        if not ok:
            return ok, why
        return (True, "") if ctx.kb.web or ctx.kb.urls else (False, "no web content")

    def collect_points(self, ctx) -> list[tuple[str, dict[str, str]]]:
        """Return [(base_url_without_query, params)] from crawled links, GET forms and historical URLs."""
        points: dict[tuple[str, tuple], dict] = {}

        def add(url: str, params: dict):
            if not params or not ctx.scope.url_in_scope(url):
                return
            u = urlparse(url)
            base = urlunparse((u.scheme, u.netloc, u.path or "/", "", "", ""))
            key = (base, tuple(sorted(params)))
            points.setdefault(key, params)

        for url in ctx.kb.urls:
            add(url, dict(parse_qsl(urlparse(url).query, keep_blank_values=True)))
        for w in ctx.kb.web:
            if not w["body"]:
                continue
            soup = BeautifulSoup(w["body"], "html.parser")
            base = w["final_url"] or w["url"]
            for a in soup.find_all("a", href=True)[:300]:
                href = urljoin(base, a["href"])
                if "?" in href:
                    add(href, dict(parse_qsl(urlparse(href).query, keep_blank_values=True)))
            for form in soup.find_all("form"):
                if (form.get("method") or "get").lower() != "get":
                    continue   # never submit state-changing forms
                fields = {i.get("name"): i.get("value") or "test" for i in form.find_all(["input", "select", "textarea"])
                          if i.get("name") and (i.get("type") or "").lower() not in ("password", "submit", "file", "hidden")}
                add(urljoin(base, form.get("action") or base), fields)
        return [(k[0], v) for k, v in list(points.items())[: self.MAX_URLS]]

    async def run(self, ctx: AssessmentContext) -> int:
        points = self.collect_points(ctx)
        ctx.log(f"Testing {len(points)} parameterised endpoint(s)", module=self.name)
        res = await gather_limited(5, [self._test(ctx, base, params) for base, params in points])
        return sum(r for r in res if isinstance(r, int))

    async def _test(self, ctx: AssessmentContext, base: str, params: dict[str, str]) -> int:
        baseline = await ctx.fetch("GET", base + "?" + urlencode(params), follow_redirects=False)
        if baseline is None:
            return 0
        base_text = baseline.text
        found = 0
        for name in list(params)[: self.MAX_PARAMS]:
            ctx.check_cancel()
            # 1. reflected XSS canary: harmless marker containing HTML metacharacters
            marker = f"rx{secrets.token_hex(3)}"
            canary = f"{marker}\"'<{marker}x>"
            r = await ctx.fetch("GET", base + "?" + urlencode({**params, name: canary}), follow_redirects=False)
            if r is not None and "html" in r.headers.get("content-type", "") and f"<{marker}x>" in r.text:
                found += 1
                idx = r.text.find(f"<{marker}x>")
                ctx.report(Finding(
                    title="Reflected XSS indicator (unencoded parameter reflection)", severity="high", asset=base,
                    source=self.name, category="A03 Injection", cwe="CWE-79", confidence=0.8,
                    description=f"Parameter '{name}' is reflected into the HTML response without encoding '<' and '>'. "
                                "This is a strong indicator of reflected cross-site scripting.",
                    remediation="Context-aware output encoding for all user input; add a strict CSP.",
                    evidence=[("request", f"GET {base}?{name}={canary}"),
                              ("response_snippet", r.text[max(0, idx - 120): idx + 120])]))
            # 2. SQL error-based indicator: a quote that triggers a DB error absent from the baseline
            for payload in ("'", "\""):
                r = await ctx.fetch("GET", base + "?" + urlencode({**params, name: (params[name] or "1") + payload}),
                                    follow_redirects=False)
                if r is None:
                    continue
                m = SQL_ERRORS.search(r.text)
                if m and not SQL_ERRORS.search(base_text):
                    found += 1
                    ctx.report(Finding(
                        title="SQL injection indicator (database error on quote)", severity="high", asset=base,
                        source=self.name, category="A03 Injection", cwe="CWE-89", confidence=0.75,
                        description=f"Appending {payload} to parameter '{name}' produced a database error that does not "
                                    "appear in the baseline response, indicating unsanitised input reaches a SQL query.",
                        remediation="Use parameterised queries / prepared statements everywhere; never concatenate SQL.",
                        evidence=[("request", f"GET {base}?{name}={params[name]}{payload}"),
                                  ("db_error", r.text[max(0, m.start() - 100): m.end() + 150])]))
                    break
            # 3. open redirect
            if REDIRECT_PARAMS.match(name):
                target = "https://reconx-redirect-check.example/"
                r = await ctx.fetch("GET", base + "?" + urlencode({**params, name: target}), follow_redirects=False)
                if r is not None and r.status_code in (301, 302, 303, 307, 308) and \
                        r.headers.get("location", "").startswith(target.rstrip("/")):
                    found += 1
                    ctx.report(Finding(
                        title="Open redirect", severity="medium", asset=base, source=self.name,
                        category="A01 Broken Access Control", cwe="CWE-601", confidence=0.95,
                        description=f"Parameter '{name}' redirects to arbitrary external URLs (phishing / OAuth token theft).",
                        remediation="Allow-list redirect destinations or use relative paths only.",
                        evidence=[("request", f"GET {base}?{name}={target}"),
                                  ("response", f"{r.status_code} Location: {r.headers.get('location')}")]))
        return found
