"""ReconX Custom Detection Rules Engine.

Rules are YAML documents in rules/web/. Two kinds:

* ``request`` rules send one request per web origin (e.g. GET /.git/HEAD) and evaluate matchers on the response.
* ``passive`` rules evaluate matchers on responses already collected by the HTTP probe (no extra traffic).

Matcher types: status, word, regex, header, size (min/max), negative (any matcher with ``negate: true``).
``condition: and|or`` combines matchers. ``extract`` is a regex whose first match is saved as evidence.
Soft-404 protection: request-rule responses that look like the origin's random-path response are discarded.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from app.core.configuration import RULES_DIR
from app.core.models import SEVERITIES

log = logging.getLogger("reconx.rules")


@dataclass
class Matcher:
    type: str
    part: str = "body"
    words: list[str] = field(default_factory=list)
    regex: list[re.Pattern] = field(default_factory=list)
    status: list[int] = field(default_factory=list)
    header: str = ""
    min_size: int | None = None
    max_size: int | None = None
    condition: str = "or"
    negate: bool = False

    def match(self, status: int, headers: dict[str, str], body: str) -> bool:
        result = self._match(status, headers, body)
        return not result if self.negate else result

    def _part(self, headers: dict[str, str], body: str) -> str:
        if self.part == "header":
            return "\n".join(f"{k}: {v}" for k, v in headers.items())
        if self.part == "all":
            return "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n\n" + body
        return body

    def _match(self, status, headers, body) -> bool:
        t = self.type
        if t == "status":
            return status in self.status
        if t == "size":
            n = len(body)
            return (self.min_size is None or n >= self.min_size) and (self.max_size is None or n <= self.max_size)
        if t == "header":
            value = {k.lower(): v for k, v in headers.items()}.get(self.header.lower())
            if value is None:
                return False
            if self.regex:
                return any(r.search(value) for r in self.regex)
            if self.words:
                return any(w.lower() in value.lower() for w in self.words)
            return True
        hay = self._part(headers, body)
        if t == "word":
            hits = [w in hay for w in self.words]
        elif t == "regex":
            hits = [bool(r.search(hay)) for r in self.regex]
        else:
            return False
        return all(hits) if self.condition == "and" else any(hits)


@dataclass
class Rule:
    id: str
    name: str
    severity: str
    kind: str                       # request | passive
    matchers: list[Matcher]
    condition: str = "and"
    method: str = "GET"
    paths: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    category: str = "A05 Security Misconfiguration"
    cwe: str = ""
    confidence: float = 0.8
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    extract: re.Pattern | None = None
    tags: list[str] = field(default_factory=list)
    file: str = ""

    def evaluate(self, status: int, headers: dict[str, str], body: str) -> bool:
        results = (m.match(status, headers, body) for m in self.matchers)
        return all(results) if self.condition == "and" else any(results)

    def extract_evidence(self, body: str) -> str:
        if self.extract:
            m = self.extract.search(body)
            if m:
                return m.group(0)[:500]
        return body[:300]


def _compile_matcher(d: dict) -> Matcher:
    flags = re.I if d.get("case_insensitive", True) else 0
    return Matcher(
        type=d["type"], part=d.get("part", "body"), words=list(d.get("words", [])),
        regex=[re.compile(r, flags | re.M) for r in d.get("regex", [])], status=[int(s) for s in d.get("status", [])],
        header=d.get("header", ""), min_size=d.get("min_size"), max_size=d.get("max_size"),
        condition=d.get("condition", "or"), negate=bool(d.get("negate", False)))


def parse_rule(d: dict, file: str = "") -> Rule:
    for key in ("id", "name", "severity", "matchers"):
        if key not in d:
            raise ValueError(f"rule missing '{key}'")
    sev = str(d["severity"]).lower()
    if sev not in SEVERITIES:
        raise ValueError(f"rule {d['id']}: invalid severity {sev}")
    req = d.get("request")
    paths = req.get("paths") or [req.get("path", "/")] if req else []
    return Rule(
        id=d["id"], name=d["name"], severity=sev, kind="request" if req else "passive",
        matchers=[_compile_matcher(m) for m in d["matchers"]], condition=d.get("condition", "and"),
        method=(req or {}).get("method", "GET").upper(), paths=paths, headers=(req or {}).get("headers", {}),
        body=(req or {}).get("body"), category=d.get("category", "A05 Security Misconfiguration"), cwe=d.get("cwe", ""),
        confidence=float(d.get("confidence", 0.8)), description=d.get("description", ""),
        remediation=d.get("remediation", ""), references=d.get("references", []),
        extract=re.compile(d["extract"], re.I | re.M) if d.get("extract") else None, tags=d.get("tags", []), file=file)


def load_rules(directory: Path | None = None) -> tuple[list[Rule], list[str]]:
    """Load every *.yaml rule file. Returns (rules, errors) so the UI can show broken rules."""
    directory = directory or RULES_DIR / "web"
    rules, errors = [], []
    for path in sorted(directory.glob("*.y*ml")):
        try:
            docs = yaml.safe_load(path.read_text(encoding="utf-8")) or []
            for d in docs if isinstance(docs, list) else [docs]:
                try:
                    rules.append(parse_rule(d, path.name))
                except (ValueError, KeyError, re.error) as e:
                    errors.append(f"{path.name}: {d.get('id', '?')}: {e}")
        except yaml.YAMLError as e:
            errors.append(f"{path.name}: {e}")
    ids = [r.id for r in rules]
    for dup in {i for i in ids if ids.count(i) > 1}:
        errors.append(f"duplicate rule id: {dup}")
    return rules, errors


def looks_like_soft404(body: str, baseline: str | None, status: int, baseline_status: int | None) -> bool:
    """True if a response is probably the site's generic 'not found' / catch-all page."""
    if baseline is None or baseline_status is None or status != baseline_status:
        return False
    if not body and not baseline:
        return True
    a, b = len(body), len(baseline)
    if max(a, b) == 0:
        return True
    return abs(a - b) / max(a, b) < 0.08
