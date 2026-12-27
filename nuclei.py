"""Nuclei integration: runs templates against live in-scope URLs and normalises JSONL results."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from app.core.engine import AssessmentContext, AssessmentModule
from app.core.models import Finding
from app.integrations.tool_runner import run_tool


def parse_nuclei_line(line: str) -> Finding | None:
    try:
        d = json.loads(line)
    except ValueError:
        return None
    info = d.get("info", {})
    cls = info.get("classification") or {}
    cves = cls.get("cve-id") or []
    cwes = cls.get("cwe-id") or []
    refs = info.get("reference") or []
    evidence = [("template", d.get("template-id", "")), ("matched_at", d.get("matched-at", ""))]
    if d.get("extracted-results"):
        evidence.append(("extracted", "\n".join(map(str, d["extracted-results"]))[:2000]))
    if d.get("curl-command"):
        evidence.append(("curl", d["curl-command"][:2000]))
    return Finding(
        title=info.get("name", d.get("template-id", "nuclei finding")), severity=info.get("severity", "info"),
        asset=d.get("matched-at") or d.get("host", ""), source="web.nuclei",
        category=", ".join(info.get("tags", [])[:3]) if isinstance(info.get("tags"), list) else str(info.get("tags", "")),
        description=info.get("description", "") or f"Nuclei template {d.get('template-id')} matched.",
        remediation=info.get("remediation", ""), cve=(cves[0].upper() if cves else ""),
        cwe=(cwes[0].upper() if cwes else ""), cvss=cls.get("cvss-score"), confidence=0.85,
        references=refs if isinstance(refs, list) else [refs], evidence=evidence,
        tags=["nuclei:" + d.get("template-id", "")])


class NucleiModule(AssessmentModule):
    name = "web.nuclei"
    title = "Nuclei Template Scan"
    phase = "active"
    description = "Runs ProjectDiscovery Nuclei templates against live in-scope web endpoints (if installed)."

    def available(self, ctx):
        ok, why = super().available(ctx)
        if not ok:
            return ok, why
        if not ctx.config.get("nuclei.enabled", True):
            return False, "disabled in settings"
        if not ctx.config.tool_path("nuclei"):
            return False, "nuclei not installed (apt install nuclei)"
        return (True, "") if ctx.kb.web else (False, "no live web endpoints")

    async def run(self, ctx: AssessmentContext) -> int:
        urls = sorted({w["final_url"] or w["url"] for w in ctx.kb.web if ctx.scope.url_in_scope(w["final_url"] or w["url"])})
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("\n".join(urls))
            target_file = fh.name
        args = [ctx.config.tool_path("nuclei"), "-l", target_file, "-jsonl", "-silent", "-nc",
                "-severity", ctx.config.get("nuclei.severity", "low,medium,high,critical"),
                "-rl", str(ctx.config.get("nuclei.rate_limit", 50)), "-timeout", str(int(ctx.timeout))]
        if ctx.config.get("nuclei.tags"):
            args += ["-tags", ctx.config.get("nuclei.tags")]
        ctx.log(f"Nuclei against {len(urls)} URL(s)", module=self.name)
        try:
            res = await run_tool(args, timeout=3600)
        finally:
            Path(target_file).unlink(missing_ok=True)
        count = 0
        for line in res.stdout.splitlines():
            f = parse_nuclei_line(line)
            if f:
                ctx.report(f)
                count += 1
        if res.timed_out:
            ctx.log("Nuclei timed out; partial results kept", "warning", self.name)
        return count
