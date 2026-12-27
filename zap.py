"""OWASP ZAP integration through its REST API (start ZAP with: zaproxy -daemon -port 8080 -config api.key=KEY)."""
from __future__ import annotations

import asyncio

import httpx

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding

ZAP_RISK = {"Informational": "info", "Low": "low", "Medium": "medium", "High": "high"}
ZAP_CONF = {"False Positive": 0.1, "Low": 0.4, "Medium": 0.65, "High": 0.85, "Confirmed": 0.98}


class ZAPClient:
    def __init__(self, base: str, key: str, timeout: float = 30):
        self.base = base.rstrip("/")
        self.key = key
        self.http = httpx.AsyncClient(timeout=timeout)

    async def call(self, component: str, kind: str, name: str, **params) -> dict:
        params["apikey"] = self.key
        r = await self.http.get(f"{self.base}/JSON/{component}/{kind}/{name}/", params=params)
        r.raise_for_status()
        return r.json()

    async def version(self) -> str:
        return (await self.call("core", "view", "version"))["version"]

    async def close(self):
        await self.http.aclose()


def zap_alert_to_finding(a: dict) -> Finding:
    refs = [r for r in (a.get("reference") or "").split("\n") if r.strip()]
    return Finding(
        title=a.get("alert") or a.get("name", "ZAP alert"), severity=ZAP_RISK.get(a.get("risk", ""), "info"),
        asset=a.get("url", ""), source="web.zap", category="ZAP: " + a.get("pluginId", ""),
        description=a.get("description", ""), remediation=a.get("solution", ""),
        cwe=f"CWE-{a['cweid']}" if a.get("cweid") not in (None, "", "-1", "0") else "",
        confidence=ZAP_CONF.get(a.get("confidence", "Medium"), 0.6), references=refs,
        evidence=[("parameter", a.get("param", "")), ("evidence", a.get("evidence", "")),
                  ("attack", a.get("attack", ""))])


class ZAPModule(AssessmentModule):
    name = "web.zap"
    title = "OWASP ZAP Scan"
    phase = "active"
    description = "Spider + passive scan (optional active scan) via a running ZAP daemon; alerts are normalised and correlated."
    default_enabled = False

    def available(self, ctx):
        ok, why = super().available(ctx)
        if not ok:
            return ok, why
        if not ctx.config.get("zap.enabled"):
            return False, "ZAP disabled in settings"
        return (True, "") if ctx.kb.web else (False, "no live web endpoints")

    async def run(self, ctx: AssessmentContext) -> int:
        zap = ZAPClient(ctx.config.get("zap.api_url"), ctx.config.get("zap.api_key", ""))
        try:
            ctx.log(f"Connected to ZAP {await zap.version()}", module=self.name)
            roots = sorted({w["final_url"] or w["url"] for w in ctx.kb.web})[:20]
            for url in roots:
                ctx.check_cancel()
                sid = (await zap.call("spider", "action", "scan", url=url, maxChildren="30", recurse="true"))["scan"]
                while int((await zap.call("spider", "view", "status", scanId=sid))["status"]) < 100:
                    ctx.check_cancel()
                    await asyncio.sleep(2)
                ctx.log(f"ZAP spider finished: {url}", module=self.name)
                if ctx.config.get("zap.active_scan"):
                    aid = (await zap.call("ascan", "action", "scan", url=url, recurse="true"))["scan"]
                    while int((await zap.call("ascan", "view", "status", scanId=aid))["status"]) < 100:
                        ctx.check_cancel()
                        await asyncio.sleep(5)
            while int((await zap.call("pscan", "view", "recordsToScan"))["recordsToScan"]) > 0:
                await asyncio.sleep(2)
            count = 0
            for url in roots:
                alerts = (await zap.call("core", "view", "alerts", baseurl=url, start="0", count="2000"))["alerts"]
                for a in alerts:
                    if ctx.scope.url_in_scope(a.get("url", "")):
                        ctx.report(zap_alert_to_finding(a))
                        count += 1
            return count
        except httpx.HTTPError as e:
            raise RuntimeError(f"ZAP API unreachable at {ctx.config.get('zap.api_url')}: {e}") from e
        finally:
            await zap.close()
