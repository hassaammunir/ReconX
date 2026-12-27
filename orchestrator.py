"""Assessment Workflow Manager: runs the module pipeline for one assessment."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Callable

from app.core.configuration import Configuration, get_config
from app.core.engine import AssessmentCancelled, AssessmentContext, AssessmentModule, make_http_client
from app.database.db import Database, get_db, utcnow

log = logging.getLogger("reconx.orchestrator")


def module_registry() -> list[AssessmentModule]:
    """All pipeline modules in execution order. Imported lazily to keep startup fast."""
    from app.reconnaissance.passive.dns_enum import DNSEnumerationModule
    from app.reconnaissance.passive.ct_logs import CertificateTransparencyModule
    from app.reconnaissance.passive.subdomains import SubdomainDiscoveryModule
    from app.reconnaissance.passive.whois_rdap import WhoisModule
    from app.reconnaissance.passive.ip_intel import IPIntelligenceModule
    from app.reconnaissance.passive.history import HistoricalAssetsModule
    from app.reconnaissance.active.port_scanner import PortScanModule
    from app.reconnaissance.active.http_probe import HTTPProbeModule
    from app.reconnaissance.active.tls_analyzer import TLSAnalysisModule
    from app.vulnerability.detection.web_scanner import WebRulesModule, InjectionIndicatorModule
    from app.integrations.nuclei import NucleiModule
    from app.integrations.zap import ZAPModule
    from app.reverse_engineering.javascript.js_module import JavaScriptIntelligenceModule
    from app.vulnerability.intelligence.cve_module import VulnerabilityIntelligenceModule
    from app.vulnerability.correlation.correlator import CorrelationModule
    from app.monitoring.change_detection import ChangeDetectionModule

    return [
        DNSEnumerationModule(), CertificateTransparencyModule(), HistoricalAssetsModule(), WhoisModule(),
        SubdomainDiscoveryModule(), IPIntelligenceModule(),
        PortScanModule(), HTTPProbeModule(), TLSAnalysisModule(),
        # JS runs before injection testing so endpoints recovered from bundles get tested too
        JavaScriptIntelligenceModule(), WebRulesModule(), InjectionIndicatorModule(), NucleiModule(), ZAPModule(),
        VulnerabilityIntelligenceModule(), CorrelationModule(), ChangeDetectionModule(),
    ]


def module_catalog() -> list[dict]:
    return [{"name": m.name, "title": m.title, "phase": m.phase, "description": m.description,
             "default": m.default_enabled} for m in module_registry()]


class Orchestrator:
    def __init__(self, db: Database | None = None, config: Configuration | None = None):
        self.db = db or get_db()
        self.config = config or get_config()
        self._ctx: AssessmentContext | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def cancel(self) -> None:
        """Thread-safe cancellation request."""
        if self._ctx and self._loop:
            self._loop.call_soon_threadsafe(self._ctx.cancel_event.set)

    def run_sync(self, **kw) -> int:
        """Entry point for worker threads: runs the async pipeline in a private event loop."""
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            return loop.run_until_complete(self.run(**kw))
        finally:
            loop.close()
            self._loop = None

    async def run(self, *, project_id: int, name: str, mode: str, modules: list[str] | None = None,
                  emit: Callable[[dict], None] | None = None, overrides: dict | None = None) -> int:
        targets = self.db.list_targets(project_id)
        if not targets:
            raise ValueError("Project has no registered targets")
        if mode in ("active", "hybrid"):
            unauthorized = [t["value"] for t in targets if not t["authorized"]]
            if unauthorized:
                raise PermissionError("Active testing requires authorization for every target. Not authorized: "
                                      + ", ".join(unauthorized[:5]))
        for key, value in (overrides or {}).items():
            self.config.set(key, value, persist=False)

        registry = module_registry()
        selected = modules or [m.name for m in registry if m.default_enabled]
        # correlation and change detection always run: they are what turns raw output into an assessment
        selected = list(dict.fromkeys(selected + ["analysis.correlation", "analysis.changes"]))
        aid = self.db.create_assessment(project_id, name, mode, {"modules": selected, "overrides": overrides or {}})
        ctx = AssessmentContext(db=self.db, config=self.config, assessment_id=aid, project_id=project_id, mode=mode,
                                targets=targets, modules=selected, emit=emit)
        self._ctx = ctx
        ctx.emit({"type": "started", "name": name, "mode": mode, "targets": len(targets)})
        ctx.log(f"Assessment #{aid} '{name}' started in {mode} mode against {len(targets)} target(s)")

        pipeline = [m for m in registry if m.name in ctx.enabled_modules]
        for m in pipeline:
            self.db.set_module_status(aid, m.name, "pending")

        status = "completed"
        t0 = time.monotonic()
        failures = 0
        async with make_http_client(self.config) as client:
            ctx.http = client
            for idx, module in enumerate(pipeline):
                ctx.emit({"type": "progress", "percent": int(idx / len(pipeline) * 100), "module": module.name,
                          "title": module.title})
                ok, reason = module.available(ctx)
                if not ok:
                    self.db.set_module_status(aid, module.name, "skipped", message=reason)
                    ctx.emit({"type": "module", "module": module.name, "status": "skipped", "message": reason})
                    continue
                self.db.set_module_status(aid, module.name, "running")
                ctx.emit({"type": "module", "module": module.name, "status": "running", "title": module.title})
                started = time.monotonic()
                try:
                    ctx.check_cancel()
                    items = await module.run(ctx)
                    took = time.monotonic() - started
                    self.db.set_module_status(aid, module.name, "completed", items=items or 0, message=f"{took:.1f}s")
                    ctx.emit({"type": "module", "module": module.name, "status": "completed", "items": items or 0})
                    ctx.log(f"[{module.name}] completed: {items or 0} item(s) in {took:.1f}s", module=module.name)
                except AssessmentCancelled:
                    self.db.set_module_status(aid, module.name, "cancelled")
                    status = "cancelled"
                    ctx.log("Assessment cancelled by user", "warning")
                    break
                except Exception as e:  # a failed module must not kill the assessment
                    failures += 1
                    log.exception("module %s failed", module.name)
                    self.db.set_module_status(aid, module.name, "failed", message=f"{type(e).__name__}: {e}")
                    ctx.emit({"type": "module", "module": module.name, "status": "failed", "message": str(e)})
                    ctx.log(f"[{module.name}] failed: {e}", "error", module=module.name)

        if status == "completed" and failures:
            status = "partial"
        summary = self._summary(aid)
        summary["duration_sec"] = round(time.monotonic() - t0, 1)
        self.db.update_assessment(aid, status=status, finished_at=utcnow(), summary_json=json.dumps(summary))
        ctx.emit({"type": "progress", "percent": 100, "module": "", "title": "Finished"})
        ctx.emit({"type": "done", "status": status, "summary": summary})
        ctx.log(f"Assessment #{aid} {status} in {summary['duration_sec']}s — {summary['vulns']} finding(s)")
        self._ctx = None
        return aid

    def _summary(self, aid: int) -> dict:
        q = lambda t: self.db.scalar(f"SELECT COUNT(*) FROM {t} WHERE assessment_id=?", (aid,)) or 0
        sev = {r["severity"]: r["n"] for r in self.db.query(
            "SELECT severity, COUNT(*) n FROM vulnerabilities WHERE assessment_id=? GROUP BY severity", (aid,))}
        return {"domains": q("domains"), "subdomains": q("subdomains"), "ips": q("ip_addresses"),
                "services": q("services"), "web": q("web_endpoints"), "vulns": q("vulnerabilities"), "severity": sev}
