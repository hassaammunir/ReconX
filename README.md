# ReconX

**Intelligent Internet-Facing Asset Discovery, Reverse Engineering & Hybrid Vulnerability Assessment Platform**

ReconX is a PySide6 desktop application (plus a headless CLI) that discovers an organisation's internet-facing
attack surface, tests it, reverse engineers its client-side JavaScript and binaries, correlates everything into
one asset graph, scores risk from evidence, tracks changes over time and writes professional reports.

> **Authorised use only.** Active modules (port scanning, HTTP probing, web checks) run only against targets you
> registered *and* marked as authorised. Everything an engine touches is checked against that scope first.

---

## Quick start

### Kali Linux (recommended for full tool integration)
```bash
cd ReconX
bash setup_kali.sh            # apt tools + venv + pip requirements + tests
source .venv/bin/activate
python main.py                # GUI
```

### Windows
```powershell
cd C:\ReconX                  # keep the folder path SHORT (see Troubleshooting)
powershell -ExecutionPolicy Bypass -File .\run_windows.ps1
```
On Windows the built-in scanners are used when Nmap / Nuclei / Subfinder are not installed.

### Headless CLI
```bash
python main.py scan --project Acme --targets example.com --mode passive --report html
python main.py scan --project Acme --targets-file scope.txt --mode hybrid --authorized --ports top1000 --report pdf
python main.py report --assessment 3 --format pdf      # html | pdf | json | csv
python main.py list
python main.py monitor                                  # runs scheduled reassessments forever (tmux / systemd)
```

---

## The assessment pipeline

| # | Module | Phase | What it does |
|---|--------|-------|--------------|
| 1 | `passive.dns` | passive | A/AAAA/CNAME/MX/NS/TXT/SOA/CAA, SPF + DMARC analysis, CAA, DNSSEC, **AXFR test** (active mode only) |
| 2 | `passive.ct` | passive | Certificate Transparency (crt.sh → CertSpotter fallback): subdomains + certificate history |
| 3 | `passive.history` | passive | Wayback CDX: archived hosts, parameterised URLs, historically exposed sensitive files |
| 4 | `passive.whois` | passive | RDAP registration: registrar, expiry, transfer lock |
| 5 | `passive.subdomains` | passive | Subfinder + DNS wordlist, wildcard detection, resolution, **dangling-CNAME takeover check** |
| 6 | `passive.ipintel` | passive | PTR, ASN / prefix / country (Team Cymru DNS), CDN / cloud classification |
| 7 | `active.ports` | active | Nmap `-sV` or ReconX async scanner + banner fingerprinting, risky-service and **unauthenticated Redis / Elasticsearch / Docker / anonymous FTP** verification |
| 8 | `active.http` | active | HTTP probing, title/headers, **technology fingerprinting** (`rules/technologies.yaml`), security-header score, cookie flags |
| 9 | `active.tls` | active | Protocol support (TLS 1.0–1.3), cipher, expiry, trust chain, hostname match, key strength, grade |
| 10 | `js.analysis` | active | Script discovery, beautify, **esprima AST**, endpoints, secrets, DOM sinks, libraries, **source-map unpacking** |
| 11 | `web.rules` | active | **Custom Detection Rules Engine** (`rules/web/*.yaml`) with soft-404 protection |
| 12 | `web.injection` | active | Non-destructive SQLi error, reflected-XSS canary and open-redirect indicators on discovered parameters |
| 13 | `web.nuclei` | active | Nuclei templates against live in-scope URLs (if installed) |
| 14 | `web.zap` | active | OWASP ZAP spider + passive (optional active) scan via REST API |
| 15 | `intel.cve` | analysis | Components → **NVD** (CPE) / **OSV** (npm, PyPI, …), CVSS, **CISA KEV**, **FIRST EPSS** |
| 16 | `analysis.correlation` | analysis | Asset graph, cross-tool de-duplication, evidence-based risk, attack chains, systemic issues |
| 17 | `analysis.changes` | analysis | Diff against the previous assessment → monitoring events |

Modes: **passive** (public sources only), **active** (direct testing), **hybrid** (passive discovery feeds active testing).

## Original ReconX engines
* **Hybrid Reconnaissance**: every passive discovery (CT, Wayback, wordlist) is resolved and handed to the active engine through a shared knowledge base and a **scope guard**.
* **Attack Surface Intelligence**: a networkx graph of domain → host → IP → service → technology → CVE, drawn as an interactive map.
* **JavaScript Intelligence**: AST + regex hybrid analysis, entropy-filtered secret detection, postMessage origin-check detection, source-map bundle extraction.
* **Correlation Engine**: findings from different tools about the same host/CVE are merged; independent corroboration raises confidence (noisy-OR).
* **Evidence-Based Risk Scoring** (`app/vulnerability/scoring/risk.py`): `impact × confidence × exposure × exploitability(KEV/EPSS) × evidence`, rolled up per asset and per assessment (0–100).
* **Asset Change Detection**: new or removed subdomains, IPs and services, version changes, TLS changes, new and resolved vulnerabilities.
* **Custom Detection Rules**: YAML rules with status / word / regex / header / size matchers, negation, extraction, request and passive kinds.
* **CVSS 3.1 calculator** implemented from the FIRST specification (used for OSV vectors).
* **Binary RE**: PE/ELF metadata, mitigations (ASLR/DEP/CFG/PIE/RELRO/canary/FORTIFY), suspicious API capability mapping, unsafe-function detection, string classification, Capstone disassembly, prologue + call-target function identification, YARA, Ghidra headless decompilation, binary diffing, risk score.

## Writing a detection rule
```yaml
# rules/web/my_rules.yaml
- id: grafana-public-dashboard
  name: Grafana anonymous dashboard access
  severity: medium
  category: A01 Broken Access Control
  cwe: CWE-284
  request: {path: /api/search}
  matchers:
    - {type: status, status: [200]}
    - {type: regex, regex: ['"type":\s*"dash-db"']}
  extract: '"title":"[^"]+"'
  remediation: Disable anonymous access in grafana.ini.
```
Rules without `request:` are *passive* and are evaluated on responses already collected.

## Project layout
```
main.py                     GUI + CLI entry point
config/default.yaml         settings (overridden by config/user.yaml written by the Settings page)
app/core/                   configuration, logging, engine primitives, orchestrator, scheduler
app/database/               SQLite schema + data layer
app/reconnaissance/passive  DNS, CT, Wayback, RDAP, subdomains, IP intel
app/reconnaissance/active   port scanner, HTTP probe, fingerprinting, TLS
app/vulnerability/          detection (rules engine, web scanner), intelligence (NVD/OSV/KEV/EPSS),
                            correlation, scoring (CVSS, risk)
app/reverse_engineering/    javascript/, binary/
app/integrations/           nmap, nuclei, zap, ghidra (+ Ghidra export script), tool runner
app/monitoring/             change detection
app/reporting/              HTML/PDF/JSON/CSV reports (Jinja2 + xhtml2pdf)
app/ui/                     PySide6 interface (15 pages)
rules/                      technologies.yaml, web/*.yaml, yara/*.yar, wordlists/
tests/                      pytest suite (incl. end-to-end pipeline against a local server)
```

## Tests
```bash
python -m pytest
```

## Troubleshooting
**"This application failed to start because no Qt platform plugin could be initialized"** on Windows:
1. Keep ReconX in a short path such as `C:\ReconX`. Qt cannot load plugins from very deep folders: with debug
   logging the error reads *"The filename or extension is too long"*.
2. `run_windows.ps1` clears `QT_PLUGIN_PATH`, `QT_QPA_PLATFORM_PLUGIN_PATH` and `QT_QPA_PLATFORM` before launching.
3. To see the exact cause, run with `QT_DEBUG_PLUGINS=1` and `QT_FORCE_STDERR_LOGGING=1`.
4. The Microsoft Visual C++ 2015-2022 Redistributable (x64) must be installed.

**Kali: `qt.qpa.plugin: Could not load the Qt platform plugin "xcb"`**: `sudo apt install libxcb-cursor0 libxkbcommon-x11-0`.

**Ghidra**: `sudo apt install ghidra`, then Settings → Ghidra analyzeHeadless = `/usr/share/ghidra/support/analyzeHeadless`.

**ZAP**: `zaproxy -daemon -port 8080 -config api.key=YOURKEY`, then enable ZAP in Settings.

**NVD rate limits**: without an API key NVD allows 5 requests / 30 s (ReconX waits automatically). A free key raises this to 50.
