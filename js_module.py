"""Pipeline stage: discover, download and reverse engineer client-side JavaScript of in-scope web apps."""
from __future__ import annotations

import asyncio
import hashlib
import json
from urllib.parse import urljoin, urlparse

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding
from app.reverse_engineering.javascript.js_analyzer import JSAnalysis, analyze_js, extract_scripts


def unpack_source_map(data: dict) -> list[tuple[str, str]]:
    """Return [(original_path, original_source)] from a source map's sourcesContent (bundle extraction)."""
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    return [(s, c) for s, c in zip(sources, contents) if c and "node_modules" not in s]


class JavaScriptIntelligenceModule(AssessmentModule):
    name = "js.analysis"
    title = "JavaScript Reverse Engineering"
    phase = "active"
    description = "Script discovery, beautification, AST analysis, endpoints, secrets, sinks, libraries, source-map extraction."

    def available(self, ctx):
        ok, why = super().available(ctx)
        if not ok:
            return ok, why
        return (True, "") if ctx.kb.web else (False, "no live web endpoints")

    async def run(self, ctx: AssessmentContext) -> int:
        scripts: dict[str, str] = {}   # script url -> page
        inline: list[tuple[str, str]] = []
        for w in ctx.kb.web:
            if not w["body"]:
                continue
            page = w["final_url"] or w["url"]
            ext, inl = extract_scripts(w["body"], page)
            for s in ext:
                scripts.setdefault(s, page)
            inline += [(page, body) for body in inl]
        in_scope = {u: p for u, p in scripts.items() if ctx.scope.url_in_scope(u)}
        third_party = sorted(set(scripts) - set(in_scope))
        limit = int(ctx.config.get("scan.max_js_files", 40))
        targets = sorted(in_scope)[:limit]
        ctx.log(f"JS: {len(scripts)} script(s) referenced, {len(targets)} in scope to analyse, "
                f"{len(third_party)} third-party (recorded only), {len(inline)} inline", module=self.name)
        for u in third_party[:200]:
            ctx.db.add_js_file(ctx.assessment_id, u, page=scripts[u], libraries="third-party (not fetched)")
            host = urlparse(u).hostname or ""
            ctx.db.add_relationship(ctx.assessment_id, "url", scripts[u], "loads_script_from", "external", host)

        analysed = 0
        for url in targets:
            ctx.check_cancel()
            r = await ctx.fetch("GET", url)
            if r is None or r.status_code != 200 or len(r.content) < 20:
                continue
            src = r.text
            res = await asyncio.to_thread(analyze_js, src, url)
            await self._store(ctx, res, in_scope[url], hashlib.sha256(r.content).hexdigest())
            await self._source_map(ctx, res, url)
            analysed += 1
        for i, (page, body) in enumerate(inline[:30]):
            res = await asyncio.to_thread(analyze_js, body, f"{page}#inline-{i + 1}", False)
            await self._store(ctx, res, page, hashlib.sha256(body.encode()).hexdigest())
            analysed += 1
        return analysed

    async def _store(self, ctx: AssessmentContext, res: JSAnalysis, page: str, sha: str) -> None:
        aid = ctx.assessment_id
        libs = ", ".join(f"{l['name']} {l['version']}" for l in res.libraries)
        ctx.db.add_js_file(aid, res.url, page=page, size=res.size, sha256=sha, source_map=res.source_map, libraries=libs)
        ctx.db.add_relationship(aid, "url", page, "loads_script", "script", res.url)
        for e in res.endpoints:
            ctx.db.add_js_finding(aid, res.url, "endpoint", e["value"], e["kind"], e["line"])
            full = urljoin(page, e["value"]) if e["value"].startswith("/") else e["value"]
            if "?" in full and ctx.scope.url_in_scope(full):
                ctx.kb.urls.add(full)
        for d in res.domains:
            ctx.db.add_js_finding(aid, res.url, "domain", d)
        for c in res.config:
            ctx.db.add_js_finding(aid, res.url, "config", c["value"], c["type"], c["line"], "low")
        for lib in res.libraries:
            ctx.db.add_js_finding(aid, res.url, "library", f"{lib['name']} {lib['version']}")
            ctx.kb.components.append({"name": lib["name"], "version": lib["version"], "ecosystem": "npm",
                                      "package": lib["package"], "asset": res.url, "source": "js.analysis",
                                      "evidence": f"banner in {res.url}"})
        for s in res.secrets:
            ctx.db.add_js_finding(aid, res.url, "secret", f"{s['type']}: {s['value']}", s["context"], s["line"], s["severity"])
            ctx.report(Finding(
                title=f"Hardcoded secret in JavaScript: {s['type']}", severity=s["severity"], asset=res.url,
                source=self.name, category="A02 Cryptographic Failures", cwe="CWE-798", confidence=0.7,
                description=f"A value matching the pattern for '{s['type']}' is shipped to every browser (line {s['line']}).",
                remediation="Remove secrets from client code, rotate the credential, and proxy privileged calls server-side.",
                evidence=[("location", f"{res.url}:{s['line']}"), ("context", s["context"])]))
        sink_types: dict[str, list[dict]] = {}
        for s in res.sinks:
            ctx.db.add_js_finding(aid, res.url, "sink", s["type"], s["context"], s["line"], s["severity"])
            sink_types.setdefault(s["type"], []).append(s)
        for typ, items in sink_types.items():
            sev = items[0]["severity"]
            ctx.report(Finding(
                title=f"Client-side security pattern: {typ}", severity="low" if sev == "medium" else "info",
                asset=res.url, source=self.name, category="A03 Injection", cwe="CWE-79", confidence=0.4,
                description=f"{len(items)} occurrence(s). Dangerous DOM sinks become DOM-XSS when they receive "
                            "attacker-controlled data; review data flow into these calls.",
                remediation="Prefer textContent / safe templating; sanitise HTML with DOMPurify; validate postMessage origins.",
                evidence=[("occurrences", "\n".join(f"line {i['line']}: {i['context']}" for i in items[:10]))]))
        ctx.asset("script", res.url, f"{len(res.endpoints)} endpoints, {len(res.secrets)} secrets, {len(res.sinks)} sinks")

    async def _source_map(self, ctx: AssessmentContext, res: JSAnalysis, url: str) -> None:
        candidates = [res.source_map] if res.source_map else []
        candidates.append(url.split("?")[0] + ".map")
        for map_url in candidates:
            if not map_url.startswith("http"):
                continue
            r = await ctx.fetch("GET", map_url)
            if r is None or r.status_code != 200:
                continue
            try:
                data = json.loads(r.text)
            except ValueError:
                continue
            if "sources" not in data:
                continue
            originals = unpack_source_map(data)
            ctx.db.add_js_finding(ctx.assessment_id, url, "sourcemap", map_url, f"{len(data['sources'])} sources", 0, "medium")
            ctx.report(Finding(
                title="JavaScript source map publicly accessible", severity="medium", asset=map_url, source=self.name,
                category="Information disclosure", cwe="CWE-540", confidence=0.95,
                description=f"The source map exposes {len(data['sources'])} original source file(s), "
                            f"{len(originals)} with full source code, allowing reconstruction of the un-minified application.",
                remediation="Do not deploy .map files to production (or restrict them to internal users).",
                evidence=[("sources", "\n".join(data["sources"][:60]))]))
            # analyse recovered original sources (often contain comments, internal URLs and secrets)
            for path, content in originals[:80]:
                sub = await asyncio.to_thread(analyze_js, content, f"{map_url}::{path}", False)
                for s in sub.secrets:
                    ctx.report(Finding(
                        title=f"Secret in recovered source ({s['type']})", severity=s["severity"],
                        asset=f"{map_url}::{path}", source=self.name, category="A02 Cryptographic Failures",
                        cwe="CWE-798", confidence=0.7, description=f"Found while unpacking the source map (line {s['line']}).",
                        remediation="Rotate the credential and remove it from source.",
                        evidence=[("context", s["context"])]))
                for e in sub.endpoints:
                    ctx.db.add_js_finding(ctx.assessment_id, f"{map_url}::{path}", "endpoint", e["value"], "sourcemap", e["line"])
            return
