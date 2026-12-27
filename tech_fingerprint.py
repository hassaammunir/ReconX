"""Technology fingerprinting engine driven by rules/technologies.yaml."""
from __future__ import annotations

import re
from functools import lru_cache

import yaml
from bs4 import BeautifulSoup

from app.core.configuration import RULES_DIR


@lru_cache(maxsize=1)
def load_signatures() -> list[dict]:
    raw = yaml.safe_load((RULES_DIR / "technologies.yaml").read_text(encoding="utf-8")) or []
    sigs = []
    for item in raw:
        compiled = {loc: re.compile(rx, re.I) for loc, rx in item.get("match", {}).items()}
        sigs.append({**item, "compiled": compiled})
    return sigs


def fingerprint(headers: dict[str, str], html: str, cookies: str = "") -> list[dict]:
    """Return [{name, version, category, ecosystem, package, cpe, evidence}]."""
    hdrs = {k.lower(): v for k, v in headers.items()}
    soup_meta = ""
    scripts = ""
    if html:
        try:
            soup = BeautifulSoup(html[:400_000], "html.parser")
            gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
            soup_meta = gen.get("content", "") if gen else ""
            scripts = "\n".join(s.get("src", "") for s in soup.find_all("script") if s.get("src"))
        except Exception:
            pass
    found: dict[str, dict] = {}
    for sig in load_signatures():
        for loc, rx in sig["compiled"].items():
            if loc.startswith("header:"):
                hay = hdrs.get(loc[7:].lower(), "")
            elif loc == "cookie":
                hay = cookies or hdrs.get("set-cookie", "")
            elif loc == "html":
                hay = html[:400_000]
            elif loc == "script":
                hay = scripts
            elif loc == "meta:generator":
                hay = soup_meta
            else:
                hay = ""
            if not hay:
                continue
            m = rx.search(hay)
            if not m:
                continue
            version = (m.groupdict().get("version") or "") if m.groupdict() else ""
            entry = found.setdefault(sig["name"], {
                "name": sig["name"], "version": "", "category": sig.get("category", ""),
                "ecosystem": sig.get("ecosystem", ""), "package": sig.get("package", ""), "cpe": sig.get("cpe", ""),
                "evidence": f"{loc}: {m.group(0)[:120]}"})
            if version and not entry["version"]:
                entry["version"] = version
                entry["evidence"] = f"{loc}: {m.group(0)[:120]}"
    return list(found.values())
