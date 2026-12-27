"""Ghidra headless integration: auto-analysis, function inventory and decompilation."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.core.configuration import get_config

SCRIPT_DIR = Path(__file__).with_name("ghidra_scripts")


def ghidra_available() -> str | None:
    return get_config().tool_path("ghidra_headless")


def run_ghidra(binary: str | Path, max_decompile: int = 60, timeout: int = 1800) -> dict:
    """Blocking call (run it in a worker thread). Returns the ReconXExport JSON or {'error': ...}."""
    headless = ghidra_available()
    if not headless:
        return {"error": "Ghidra not configured. Install Ghidra (apt install ghidra) and set "
                         "tools.ghidra_headless to .../support/analyzeHeadless in Settings."}
    work = Path(tempfile.mkdtemp(prefix="reconx_ghidra_"))
    out_json = work / "export.json"
    args = [headless, str(work), "reconx", "-import", str(binary), "-scriptPath", str(SCRIPT_DIR),
            "-postScript", "ReconXExport.py", str(out_json), str(max_decompile), "-deleteProject",
            "-analysisTimeoutPerFile", str(timeout)]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 120)
        if not out_json.exists():
            tail = (proc.stdout + proc.stderr)[-3000:]
            return {"error": f"Ghidra produced no output (exit {proc.returncode}).\n{tail}"}
        return json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
    except subprocess.TimeoutExpired:
        return {"error": f"Ghidra timed out after {timeout}s"}
    finally:
        shutil.rmtree(work, ignore_errors=True)
