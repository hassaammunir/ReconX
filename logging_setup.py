"""Structured logging: human-readable console + JSON-lines file in data/logs."""
from __future__ import annotations

import json
import logging
import logging.handlers
from datetime import datetime, timezone
from pathlib import Path


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in ("assessment_id", "module", "target"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


class QtLogBridge(logging.Handler):
    """Forwards log records to a callback (the UI log console subscribes to it)."""

    def __init__(self):
        super().__init__(level=logging.INFO)
        self.listeners: list = []
        self.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        line = self.format(record)
        for cb in list(self.listeners):
            try:
                cb(record.levelname, line)
            except Exception:  # never let the UI break logging
                pass


ui_bridge = QtLogBridge()


def setup_logging(log_dir: Path, level: str = "INFO") -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(level.upper())
    for h in list(root.handlers):
        root.removeHandler(h)

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%H:%M:%S"))
    root.addHandler(console)

    fileh = logging.handlers.RotatingFileHandler(log_dir / "reconx.jsonl", maxBytes=5_000_000, backupCount=5, encoding="utf-8")
    fileh.setFormatter(JsonFormatter())
    root.addHandler(fileh)
    root.addHandler(ui_bridge)

    for noisy in ("httpx", "httpcore", "asyncio", "xhtml2pdf", "fontTools", "PIL"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
