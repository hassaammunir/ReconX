"""Centralized configuration: config/default.yaml overlaid by config/user.yaml."""
from __future__ import annotations

import copy
import shutil
import threading
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parents[2]
CONFIG_DIR = ROOT_DIR / "config"
DEFAULT_FILE = CONFIG_DIR / "default.yaml"
USER_FILE = CONFIG_DIR / "user.yaml"
RULES_DIR = ROOT_DIR / "rules"


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


class Configuration:
    """Thread-safe settings store with dotted-key access (e.g. ``cfg.get("scan.timeout")``)."""

    def __init__(self, default_file: Path = DEFAULT_FILE, user_file: Path = USER_FILE):
        self._lock = threading.RLock()
        self.default_file = Path(default_file)
        self.user_file = Path(user_file)
        self._data: dict = {}
        self._user: dict = {}
        self.reload()

    def reload(self) -> None:
        with self._lock:
            defaults = yaml.safe_load(self.default_file.read_text(encoding="utf-8")) or {}
            self._user = {}
            if self.user_file.exists():
                self._user = yaml.safe_load(self.user_file.read_text(encoding="utf-8")) or {}
            self._data = _deep_merge(defaults, self._user)

    def get(self, dotted: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self._data
            for part in dotted.split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return node

    def set(self, dotted: str, value: Any, persist: bool = True) -> None:
        with self._lock:
            # persist=False is a per-run override: it changes the live value but is never written to user.yaml
            for store in ((self._data, self._user) if persist else (self._data,)):
                node = store
                parts = dotted.split(".")
                for part in parts[:-1]:
                    node = node.setdefault(part, {})
                node[parts[-1]] = value
            if persist:
                self.save()

    def set_user(self, dotted: str, value: Any) -> None:
        """Stage a value for user.yaml without writing the file (call save() once afterwards)."""
        with self._lock:
            node = self._user
            parts = dotted.split(".")
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value

    def save(self) -> None:
        with self._lock:
            self.user_file.parent.mkdir(parents=True, exist_ok=True)
            self.user_file.write_text(yaml.safe_dump(self._user, sort_keys=True), encoding="utf-8")

    def as_dict(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._data)

    # ---- resolved paths -------------------------------------------------
    def path(self, dotted: str) -> Path:
        p = Path(self.get(dotted, ""))
        return p if p.is_absolute() else ROOT_DIR / p

    @property
    def database_path(self) -> Path:
        return self.path("general.database")

    @property
    def reports_dir(self) -> Path:
        d = self.path("general.reports_dir")
        d.mkdir(parents=True, exist_ok=True)
        return d

    def tool_path(self, name: str) -> str | None:
        """Configured path for an external tool, else whatever is on PATH."""
        configured = (self.get(f"tools.{name}") or "").strip()
        if configured and Path(configured).exists():
            return configured
        exe = {"ghidra_headless": "analyzeHeadless"}.get(name, name)
        return shutil.which(exe)


_config: Configuration | None = None


def get_config() -> Configuration:
    global _config
    if _config is None:
        _config = Configuration()
    return _config
