"""Safe subprocess execution for external security tools (argument lists only, never a shell)."""
from __future__ import annotations

import asyncio
import logging
import subprocess
from dataclasses import dataclass

from app.core.configuration import get_config

log = logging.getLogger("reconx.tools")

KNOWN_TOOLS = {
    "nmap": ["--version"],
    "nuclei": ["-version"],
    "subfinder": ["-version"],
    "httpx": ["-version"],
    "ghidra_headless": None,
}


@dataclass
class ToolResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


async def run_tool(args: list[str], timeout: float = 600, stdin: str | None = None) -> ToolResult:
    log.info("exec: %s", " ".join(args))
    proc = await asyncio.create_subprocess_exec(
        *args, stdin=asyncio.subprocess.PIPE if stdin else None,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(stdin.encode() if stdin else None), timeout)
        return ToolResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))
    except asyncio.TimeoutError:
        proc.kill()
        out, err = await proc.communicate()
        return ToolResult(-1, out.decode(errors="replace"), err.decode(errors="replace"), timed_out=True)


def tool_status() -> dict[str, dict]:
    """Detect installed tools and their versions (used by Settings and module availability)."""
    cfg = get_config()
    status = {}
    for name, version_args in KNOWN_TOOLS.items():
        path = cfg.tool_path(name)
        info = {"path": path or "", "installed": bool(path), "version": ""}
        if path and version_args:
            try:
                p = subprocess.run([path, *version_args], capture_output=True, text=True, timeout=15)
                text = (p.stdout or p.stderr).strip().splitlines()
                info["version"] = next((l.strip() for l in text if any(c.isdigit() for c in l)), "")[:80]
            except Exception as e:
                info["version"] = f"error: {e}"
        status[name] = info
    try:
        import yara  # noqa: F401
        status["yara"] = {"path": "python module", "installed": True, "version": getattr(yara, "__version__", "")}
    except Exception:
        status["yara"] = {"path": "", "installed": False, "version": ""}
    try:
        import capstone
        status["capstone"] = {"path": "python module", "installed": True, "version": capstone.__version__}
    except Exception:
        status["capstone"] = {"path": "", "installed": False, "version": ""}
    return status
