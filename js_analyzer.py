"""ReconX JavaScript Intelligence Engine (standalone: usable from the pipeline, the UI or tests).

analyze_js(source, url) returns endpoints, external domains, secrets, dangerous sinks, libraries,
configuration leaks and source-map references, using an esprima AST where feasible and tuned regexes otherwise.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

try:
    import esprima
except ImportError:  # pragma: no cover
    esprima = None
try:
    import jsbeautifier
except ImportError:  # pragma: no cover
    jsbeautifier = None

AST_LIMIT = 350_000          # bytes: esprima-python is slow on huge bundles
BEAUTIFY_LIMIT = 1_500_000

SECRET_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("critical", "AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("critical", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("critical", "Stripe secret key", re.compile(r"\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b")),
    ("high", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("high", "Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("high", "Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+")),
    ("high", "SendGrid API key", re.compile(r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b")),
    ("high", "Twilio API key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("high", "Mailgun API key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    ("high", "OpenAI / Anthropic-style API key", re.compile(r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,})\b")),
    ("medium", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("medium", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("medium", "Basic auth credentials in URL", re.compile(r"[a-z][a-z0-9+.-]*://[^\s/:@'\"]{2,}:[^\s/@'\"]{3,}@[\w.-]+", re.I)),
    ("low", "Stripe publishable key", re.compile(r"\bpk_live_[0-9a-zA-Z]{20,}\b")),
]
GENERIC_SECRET = re.compile(
    r"""(?i)["']?\b([a-z0-9_]*(?:api[_-]?key|apikey|secret|token|passwd|password|client[_-]?secret|auth)[a-z0-9_]*)\b["']?"""
    r"""\s*[:=]\s*["']([^"'\s]{12,200})["']""")
SINKS: list[tuple[str, str, re.Pattern]] = [
    ("medium", "eval() usage", re.compile(r"\beval\s*\(")),
    ("medium", "new Function() usage", re.compile(r"\bnew\s+Function\s*\(")),
    ("low", "setTimeout/setInterval with string argument", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]")),
    ("medium", "document.write sink", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("medium", "innerHTML / outerHTML assignment", re.compile(r"\.(?:inner|outer)HTML\s*=(?!=)")),
    ("low", "insertAdjacentHTML sink", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("medium", "jQuery .html() with dynamic content", re.compile(r"\.html\(\s*[a-zA-Z_$][\w$.]*\s*\)")),
    ("medium", "React dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("low", "location assignment from variable", re.compile(r"\b(?:window\.|document\.)?location(?:\.href)?\s*=\s*[a-zA-Z_$]")),
    ("low", "Token stored in localStorage", re.compile(r"localStorage\.setItem\(\s*[\"'][^\"']*(?:token|jwt|auth|session)", re.I)),
]
POSTMESSAGE_LISTENER = re.compile(r"addEventListener\(\s*[\"']message[\"']")
ORIGIN_CHECK = re.compile(r"\.origin\b")
SOURCEMAP = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)")
URL_LITERAL = re.compile(r"""["'`](https?://[^\s"'`<>\\]{4,300})["'`]""")
PATH_LITERAL = re.compile(r"""["'`](/(?:[a-zA-Z0-9_\-.~%]+/)*[a-zA-Z0-9_\-.~%{}:]*(?:\?[^\s"'`]*)?)["'`]""")
API_HINT = re.compile(r"/(api|v\d+|graphql|rest|rpc|auth|oauth|admin|internal|private|user|account|upload|download|export|config)\b", re.I)
STATIC_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webp|scss|less)(\?|$)", re.I)
INTERNAL_HOST = re.compile(r"\b[\w.-]*(?:staging|stage|dev|internal|intranet|corp|test|uat|qa|local)[\w.-]*\.[a-z]{2,}\b", re.I)
S3_BUCKET = re.compile(r"\b([a-z0-9.-]{3,63})\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com\b|s3://([a-z0-9.-]{3,63})")
FIREBASE = re.compile(r"\b([a-z0-9-]+)\.firebaseio\.com\b|\b([a-z0-9-]+)\.firebaseapp\.com\b")
LIBRARY_BANNERS: list[tuple[str, str, re.Pattern]] = [
    ("jQuery", "jquery", re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)")),
    ("jQuery UI", "jquery-ui", re.compile(r"jQuery UI - v(\d+\.\d+\.\d+)")),
    ("Lodash", "lodash", re.compile(r"(?:lodash|Lodash)[^\n]{0,40}?\bVERSION\s*=\s*['\"](\d+\.\d+\.\d+)|lodash\.com/license[^\n]*\n[^\n]*?(\d+\.\d+\.\d+)")),
    ("Bootstrap", "bootstrap", re.compile(r"Bootstrap v(\d+\.\d+\.\d+)")),
    ("AngularJS", "angular", re.compile(r"AngularJS v(\d+\.\d+\.\d+)")),
    ("React", "react", re.compile(r"React v(\d+\.\d+\.\d+)|react(?:-dom)?\.production\.min\.js[^\n]*?(\d+\.\d+\.\d+)")),
    ("Vue.js", "vue", re.compile(r"Vue\.js v(\d+\.\d+\.\d+)")),
    ("Moment.js", "moment", re.compile(r"//! moment\.js\s*(?:\n//! )?version : (\d+\.\d+\.\d+)")),
    ("Handlebars", "handlebars", re.compile(r"handlebars v(\d+\.\d+\.\d+)", re.I)),
    ("DOMPurify", "dompurify", re.compile(r"DOMPurify (\d+\.\d+\.\d+)")),
    ("axios", "axios", re.compile(r"axios v(\d+\.\d+\.\d+)|axios/(\d+\.\d+\.\d+)")),
    ("Underscore.js", "underscore", re.compile(r"Underscore\.js (\d+\.\d+\.\d+)")),
    ("Chart.js", "chart.js", re.compile(r"Chart\.js v(\d+\.\d+\.\d+)")),
]
FUNC_CALL_NAMES = {"fetch", "axios", "get", "post", "put", "delete", "patch", "open", "ajax", "request"}


@dataclass
class JSAnalysis:
    url: str
    size: int = 0
    beautified: str = ""
    endpoints: list[dict] = field(default_factory=list)        # {value, kind: path|url|call, line}
    domains: list[str] = field(default_factory=list)
    secrets: list[dict] = field(default_factory=list)          # {type, value, severity, line, context}
    sinks: list[dict] = field(default_factory=list)            # {type, severity, line, context}
    libraries: list[dict] = field(default_factory=list)        # {name, package, version}
    config: list[dict] = field(default_factory=list)           # {type, value, line}
    source_map: str = ""
    ast_used: bool = False
    functions: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d.pop("beautified", None)
        return d


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def is_minified(src: str) -> bool:
    lines = src.splitlines() or [src]
    return len(src) > 2000 and len(src) / len(lines) > 250


def beautify(src: str) -> str:
    if jsbeautifier is None or len(src) > BEAUTIFY_LIMIT:
        return src
    opts = jsbeautifier.default_options()
    opts.indent_size = 2
    try:
        return jsbeautifier.beautify(src, opts)
    except Exception:
        return src


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _context(text: str, start: int, end: int, pad: int = 60) -> str:
    return text[max(0, start - pad): end + pad].replace("\n", " ")[:240]


def _mask(value: str) -> str:
    return value if len(value) <= 10 else value[:6] + "…" + value[-4:]


def analyze_js(source: str, url: str = "inline", do_beautify: bool = True) -> JSAnalysis:
    res = JSAnalysis(url=url, size=len(source))
    code = beautify(source) if do_beautify and is_minified(source) else source
    res.beautified = code
    base_host = (urlparse(url).hostname or "").lower()

    # ---- AST pass (accurate call-site endpoints and function inventory)
    call_endpoints: list[tuple[str, int]] = []
    if esprima is not None and len(code) <= AST_LIMIT:
        counter = {"functions": 0}

        def delegate(node, meta):
            t = node.type
            if t in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
                counter["functions"] += 1
            elif t == "CallExpression" and node.arguments:
                callee = node.callee
                name = getattr(callee, "name", None) or getattr(getattr(callee, "property", None), "name", None)
                first = node.arguments[0]
                if name in FUNC_CALL_NAMES and first.type == "Literal" and isinstance(first.value, str):
                    call_endpoints.append((first.value, meta.start.line if meta and meta.start else 0))
                elif name in FUNC_CALL_NAMES and first.type == "TemplateLiteral" and first.quasis:
                    raw = "{}".join(q.value.cooked or "" for q in first.quasis)
                    call_endpoints.append((raw, meta.start.line if meta and meta.start else 0))
        for parser in (esprima.parseScript, esprima.parseModule):
            try:
                parser(code, {"tolerant": True, "loc": True}, delegate)
                res.ast_used = True
                break
            except Exception as e:  # syntax the parser does not support (e.g. newest ES features)
                res.errors.append(f"{parser.__name__}: {str(e)[:120]}")
                call_endpoints.clear()
                counter["functions"] = 0
        res.functions = counter["functions"]
    if not res.ast_used:
        res.functions = len(re.findall(r"\bfunction\b|=>", code))

    # ---- endpoints
    seen: set[str] = set()
    for value, line in call_endpoints:
        if value and value not in seen and not STATIC_EXT.search(value):
            seen.add(value)
            res.endpoints.append({"value": value, "kind": "call", "line": line})
    for m in URL_LITERAL.finditer(code):
        v = m.group(1).rstrip(".,;)")
        if v not in seen and not STATIC_EXT.search(v) and "w3.org" not in v and "schema.org" not in v:
            seen.add(v)
            res.endpoints.append({"value": v, "kind": "url", "line": _line_of(code, m.start())})
    for m in PATH_LITERAL.finditer(code):
        v = m.group(1)
        if v in seen or len(v) < 3 or STATIC_EXT.search(v) or v.startswith("//") or " " in v:
            continue
        if API_HINT.search(v) or v.count("/") >= 2:
            seen.add(v)
            res.endpoints.append({"value": v, "kind": "path", "line": _line_of(code, m.start())})

    # ---- domains
    domains = set()
    for e in res.endpoints:
        if e["value"].startswith("http"):
            h = (urlparse(e["value"]).hostname or "").lower()
            if h and h != base_host:
                domains.add(h)
    res.domains = sorted(domains)

    # ---- secrets
    for sev, typ, rx in SECRET_PATTERNS:
        for m in rx.finditer(code):
            res.secrets.append({"type": typ, "value": _mask(m.group(0)), "severity": sev,
                                "line": _line_of(code, m.start()), "context": _context(code, m.start(), m.end())})
    for m in GENERIC_SECRET.finditer(code):
        name, value = m.group(1), m.group(2)
        if shannon_entropy(value) < 3.5 or re.fullmatch(r"[a-z_.\-]+", value) or value.startswith(("http", "/", "#", "{")):
            continue   # low entropy / looks like a label, URL or template, not a credential
        if any(s["value"] == _mask(value) for s in res.secrets):
            continue
        res.secrets.append({"type": f"Hardcoded credential ({name})", "value": _mask(value), "severity": "medium",
                            "line": _line_of(code, m.start()), "context": _context(code, m.start(), m.end())})

    # ---- dangerous sinks / client-side security patterns
    for sev, typ, rx in SINKS:
        for m in list(rx.finditer(code))[:15]:
            res.sinks.append({"type": typ, "severity": sev, "line": _line_of(code, m.start()),
                              "context": _context(code, m.start(), m.end())})
    for m in POSTMESSAGE_LISTENER.finditer(code):
        window = code[m.end(): m.end() + 600]
        if not ORIGIN_CHECK.search(window):
            res.sinks.append({"type": "postMessage listener without origin validation", "severity": "medium",
                              "line": _line_of(code, m.start()), "context": _context(code, m.start(), m.end())})

    # ---- libraries
    found_libs = {}
    for name, pkg, rx in LIBRARY_BANNERS:
        m = rx.search(source[:200_000]) or rx.search(code[:200_000])
        if m:
            ver = next((g for g in m.groups() if g), "")
            if ver:
                found_libs[name] = {"name": name, "package": pkg, "version": ver}
    res.libraries = list(found_libs.values())

    # ---- configuration leaks
    for rx, typ in ((S3_BUCKET, "S3 bucket"), (FIREBASE, "Firebase project"), (INTERNAL_HOST, "Internal/staging host")):
        for m in rx.finditer(code):
            v = m.group(0)
            if typ == "Internal/staging host" and (v.endswith((".js", ".css", ".min")) or "localhost" in v):
                continue
            if not any(c["value"] == v for c in res.config):
                res.config.append({"type": typ, "value": v, "line": _line_of(code, m.start())})
    if re.search(r"[\"']?debug[\"']?\s*:\s*true", code, re.I):
        res.config.append({"type": "Debug flag enabled", "value": "debug: true", "line": 0})

    m = SOURCEMAP.search(source[-2000:]) or SOURCEMAP.search(source)
    if m:
        res.source_map = urljoin(url, m.group(1)) if url.startswith("http") else m.group(1)
    return res


def extract_scripts(html: str, page_url: str) -> tuple[list[str], list[str]]:
    """Return (external script URLs, inline script bodies) from an HTML page."""
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, "html.parser")
    external, inline = [], []
    for s in soup.find_all("script"):
        if s.get("src"):
            external.append(urljoin(page_url, s["src"]))
        elif s.string and len(s.string.strip()) > 40 and (s.get("type") or "text/javascript") in (
                "text/javascript", "module", "application/javascript"):
            inline.append(s.string)
    for link in soup.find_all("link", rel=lambda r: r and "modulepreload" in r):
        if link.get("href"):
            external.append(urljoin(page_url, link["href"]))
    return list(dict.fromkeys(external)), inline
