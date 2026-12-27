"""Vulnerability intelligence clients: NVD 2.0, OSV, CISA KEV and FIRST EPSS (all cached in SQLite)."""
from __future__ import annotations

import asyncio
import logging
import re
import time

import httpx

from app.core.configuration import Configuration
from app.database.db import Database
from app.vulnerability.scoring.cvss import base_score, severity_from_score

log = logging.getLogger("reconx.intel")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# product names as reported by Nmap / banners -> CPE 2.3 vendor:product prefix
PRODUCT_CPE = {
    "openssh": "cpe:2.3:a:openbsd:openssh", "apache httpd": "cpe:2.3:a:apache:http_server",
    "apache": "cpe:2.3:a:apache:http_server", "nginx": "cpe:2.3:a:f5:nginx",
    "microsoft iis": "cpe:2.3:a:microsoft:internet_information_services",
    "proftpd": "cpe:2.3:a:proftpd:proftpd", "vsftpd": "cpe:2.3:a:beasts:vsftpd", "exim": "cpe:2.3:a:exim:exim",
    "postfix": "cpe:2.3:a:postfix:postfix", "dovecot": "cpe:2.3:a:dovecot:dovecot",
    "mysql": "cpe:2.3:a:oracle:mysql", "mariadb": "cpe:2.3:a:mariadb:mariadb",
    "postgresql": "cpe:2.3:a:postgresql:postgresql", "redis": "cpe:2.3:a:redis:redis",
    "elasticsearch": "cpe:2.3:a:elastic:elasticsearch", "php": "cpe:2.3:a:php:php",
    "apache tomcat": "cpe:2.3:a:apache:tomcat", "lighttpd": "cpe:2.3:a:lighttpd:lighttpd",
    "dropbear": "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh", "openresty": "cpe:2.3:a:openresty:openresty",
    "jetty": "cpe:2.3:a:eclipse:jetty", "memcached": "cpe:2.3:a:memcached:memcached",
    "isc bind": "cpe:2.3:a:isc:bind", "samba": "cpe:2.3:a:samba:samba", "pure-ftpd": "cpe:2.3:a:pureftpd:pure-ftpd",
    "filezilla server": "cpe:2.3:a:filezilla-project:filezilla_server", "squid": "cpe:2.3:a:squid-cache:squid",
    "couchdb": "cpe:2.3:a:apache:couchdb", "mongodb": "cpe:2.3:a:mongodb:mongodb", "grafana": "cpe:2.3:a:grafana:grafana",
    "jenkins": "cpe:2.3:a:jenkins:jenkins", "kibana": "cpe:2.3:a:elastic:kibana", "wordpress": "cpe:2.3:a:wordpress:wordpress",
    "drupal": "cpe:2.3:a:drupal:drupal", "phpmyadmin": "cpe:2.3:a:phpmyadmin:phpmyadmin",
}


def clean_version(v: str) -> str:
    m = re.match(r"\d+(?:\.\d+){0,3}", (v or "").strip())
    return m.group(0) if m else ""


def cpe_for(name: str, version: str, cpe_hint: str = "") -> str | None:
    """Build a CPE 2.3 match string for a product/version (accepts Nmap 2.2 'cpe:/a:x:y:z' hints)."""
    ver = clean_version(version)
    if not ver:
        return None
    if cpe_hint:
        if cpe_hint.startswith("cpe:/"):
            parts = cpe_hint[5:].split(":")
            if len(parts) >= 3:
                return f"cpe:2.3:{parts[0]}:{parts[1]}:{parts[2]}:{ver}"
        elif cpe_hint.startswith("cpe:2.3:"):
            parts = cpe_hint.split(":")
            return ":".join(parts[:5]) + f":{ver}"
    low = name.lower().strip()
    for key, prefix in sorted(PRODUCT_CPE.items(), key=lambda kv: -len(kv[0])):
        if low == key or low.startswith(key + " ") or low.startswith(key):
            return f"{prefix}:{ver}"
    return None


def parse_nvd_item(item: dict) -> dict:
    cve = item["cve"]
    metrics = cve.get("metrics", {})
    score = vector = None
    sev = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = next((x for x in metrics[key] if x.get("type") == "Primary"), metrics[key][0])
            data = m["cvssData"]
            score, vector = data.get("baseScore"), data.get("vectorString")
            sev = (data.get("baseSeverity") or m.get("baseSeverity") or "").lower()
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = [d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE")]
    return {"id": cve["id"], "published": cve.get("published", ""), "cvss": score, "vector": vector or "",
            "severity": sev or severity_from_score(score), "description": desc, "cwe": cwes[0] if cwes else "",
            "references": [r["url"] for r in cve.get("references", [])][:15], "source": "NVD"}


def parse_osv_vuln(v: dict) -> dict:
    aliases = v.get("aliases", [])
    cve = next((a for a in aliases if a.startswith("CVE-")), "")
    score = vector = None
    for s in v.get("severity", []):
        if s.get("type", "").startswith("CVSS_V3") and s.get("score"):
            vector = s["score"]
            score = base_score(vector)
    sev = severity_from_score(score) if score is not None else \
        (v.get("database_specific", {}).get("severity") or "medium").lower().replace("moderate", "medium")
    fixed = []
    for aff in v.get("affected", []):
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return {"id": cve or v["id"], "osv_id": v["id"], "aliases": aliases, "published": v.get("published", ""),
            "cvss": score, "vector": vector or "", "severity": sev if sev in ("low", "medium", "high", "critical") else "medium",
            "description": v.get("summary") or v.get("details", "")[:500], "fixed_versions": sorted(set(fixed)),
            "references": [r["url"] for r in v.get("references", [])][:15], "source": "OSV",
            "cwe": next(iter(v.get("database_specific", {}).get("cwe_ids", []) or []), "")}


class IntelClient:
    def __init__(self, db: Database, config: Configuration, http: httpx.AsyncClient):
        self.db, self.config, self.http = db, config, http
        self.cache_days = float(config.get("intel.cache_days", 7))
        self.nvd_key = config.get("intel.nvd_api_key", "")
        self._nvd_interval = 0.8 if self.nvd_key else 6.5    # NVD public limits: 50 / 5 requests per 30 s
        self._nvd_last = 0.0
        self._nvd_lock = asyncio.Lock()
        self._kev: dict | None = None

    async def nvd_by_cpe(self, cpe: str) -> list[dict]:
        key = f"nvd:{cpe}"
        cached = self.db.cache_get(key, self.cache_days)
        if cached is not None:
            return cached
        async with self._nvd_lock:
            wait = self._nvd_interval - (time.monotonic() - self._nvd_last)
            if wait > 0:
                await asyncio.sleep(wait)
            headers = {"apiKey": self.nvd_key} if self.nvd_key else {}
            try:
                r = await self.http.get(NVD_URL, params={"virtualMatchString": cpe, "resultsPerPage": 200},
                                        headers=headers, timeout=httpx.Timeout(60))
            finally:
                self._nvd_last = time.monotonic()
        if r.status_code != 200:
            log.warning("NVD %s -> HTTP %s", cpe, r.status_code)
            return []
        items = [parse_nvd_item(i) for i in r.json().get("vulnerabilities", [])]
        self.db.cache_put(key, items)
        for it in items:
            self.db.put_cve(it)
        return items

    async def nvd_cve(self, cve_id: str) -> dict | None:
        key = f"nvdcve:{cve_id}"
        cached = self.db.cache_get(key, self.cache_days)
        if cached is not None:
            return cached
        headers = {"apiKey": self.nvd_key} if self.nvd_key else {}
        r = await self.http.get(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=httpx.Timeout(30))
        if r.status_code != 200 or not r.json().get("vulnerabilities"):
            return None
        item = parse_nvd_item(r.json()["vulnerabilities"][0])
        self.db.cache_put(key, item)
        self.db.put_cve(item)
        return item

    async def osv_package(self, ecosystem: str, package: str, version: str) -> list[dict]:
        key = f"osv:{ecosystem}:{package}:{version}"
        cached = self.db.cache_get(key, self.cache_days)
        if cached is not None:
            return cached
        r = await self.http.post(OSV_URL, json={"version": version, "package": {"name": package, "ecosystem": ecosystem}},
                                 timeout=httpx.Timeout(30))
        if r.status_code != 200:
            log.warning("OSV %s/%s@%s -> HTTP %s", ecosystem, package, version, r.status_code)
            return []
        items = [parse_osv_vuln(v) for v in r.json().get("vulns", [])]
        self.db.cache_put(key, items)
        for it in items:
            if it["id"].startswith("CVE-"):
                self.db.put_cve(it)
        return items

    async def kev(self) -> dict[str, dict]:
        """CISA Known Exploited Vulnerabilities catalogue, keyed by CVE."""
        if self._kev is not None:
            return self._kev
        cached = self.db.cache_get("kev", 1)
        if cached is None:
            try:
                r = await self.http.get(KEV_URL, timeout=httpx.Timeout(60))
                cached = {v["cveID"]: {"name": v.get("vulnerabilityName"), "added": v.get("dateAdded"),
                                       "ransomware": v.get("knownRansomwareCampaignUse")}
                          for v in r.json().get("vulnerabilities", [])} if r.status_code == 200 else {}
                if cached:
                    self.db.cache_put("kev", cached)
            except (httpx.HTTPError, ValueError) as e:
                log.warning("KEV download failed: %s", e)
                cached = {}
        self._kev = cached
        return cached

    async def epss(self, cves: list[str]) -> dict[str, float]:
        out: dict[str, float] = {}
        todo = []
        for c in cves:
            v = self.db.cache_get(f"epss:{c}", 3)
            if v is not None:
                out[c] = v
            else:
                todo.append(c)
        for i in range(0, len(todo), 80):
            try:
                r = await self.http.get(EPSS_URL, params={"cve": ",".join(todo[i:i + 80])}, timeout=httpx.Timeout(30))
                for row in r.json().get("data", []):
                    out[row["cve"]] = float(row["epss"])
                    self.db.cache_put(f"epss:{row['cve']}", float(row["epss"]))
            except (httpx.HTTPError, ValueError) as e:
                log.warning("EPSS lookup failed: %s", e)
        return out
