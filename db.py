"""SQLite data layer. One connection per thread, WAL mode, serialized writes."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from app.core.models import Finding, SEVERITIES

SCHEMA_FILE = Path(__file__).with_name("schema.sql")


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._shared: sqlite3.Connection | None = None
        if self.path == ":memory:":   # tests: share one in-memory connection across threads
            self._shared = self._open()
        self.init_schema()

    # ------------------------------------------------------------------ core
    def _open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL")
        return conn

    @property
    def conn(self) -> sqlite3.Connection:
        if self._shared is not None:
            return self._shared
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._open()
            self._local.conn = c
        return c

    def init_schema(self) -> None:
        with self._write_lock:
            self.conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
            self.conn.commit()

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._write_lock if self._shared is not None else _nullctx():
            return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return row[0] if row else None

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._write_lock:
            cur = self.conn.execute(sql, tuple(params))
            self.conn.commit()
            return cur.lastrowid

    # -------------------------------------------------------------- projects
    def create_project(self, name: str, description: str = "") -> int:
        existing = self.one("SELECT id FROM projects WHERE name=?", (name,))
        if existing:
            return existing["id"]
        return self.execute("INSERT INTO projects(name, description) VALUES(?,?)", (name, description))

    def list_projects(self) -> list[dict]:
        return self.query("""SELECT p.*, (SELECT COUNT(*) FROM targets t WHERE t.project_id=p.id) AS target_count,
                             (SELECT COUNT(*) FROM assessments a WHERE a.project_id=p.id) AS assessment_count
                             FROM projects p ORDER BY p.created_at DESC""")

    def delete_project(self, project_id: int) -> None:
        self.execute("DELETE FROM projects WHERE id=?", (project_id,))

    # --------------------------------------------------------------- targets
    def add_target(self, project_id: int, value: str, ttype: str, authorized: bool, notes: str = "") -> None:
        self.execute("""INSERT INTO targets(project_id, value, type, authorized, notes) VALUES(?,?,?,?,?)
                        ON CONFLICT(project_id, value) DO UPDATE SET authorized=excluded.authorized, type=excluded.type""",
                     (project_id, value, ttype, int(authorized), notes))

    def list_targets(self, project_id: int) -> list[dict]:
        return self.query("SELECT * FROM targets WHERE project_id=? ORDER BY type, value", (project_id,))

    def delete_target(self, target_id: int) -> None:
        self.execute("DELETE FROM targets WHERE id=?", (target_id,))

    # ----------------------------------------------------------- assessments
    def create_assessment(self, project_id: int, name: str, mode: str, config: dict) -> int:
        return self.execute("INSERT INTO assessments(project_id, name, mode, status, started_at, config_json) VALUES(?,?,?,?,?,?)",
                            (project_id, name, mode, "running", utcnow(), json.dumps(config)))

    def update_assessment(self, assessment_id: int, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.execute(f"UPDATE assessments SET {cols} WHERE id=?", (*fields.values(), assessment_id))

    def get_assessment(self, assessment_id: int) -> dict | None:
        return self.one("""SELECT a.*, p.name AS project_name FROM assessments a JOIN projects p ON p.id=a.project_id
                           WHERE a.id=?""", (assessment_id,))

    def list_assessments(self, project_id: int | None = None, limit: int = 500) -> list[dict]:
        sql = """SELECT a.*, p.name AS project_name,
                   (SELECT COUNT(*) FROM vulnerabilities v WHERE v.assessment_id=a.id) AS vuln_count,
                   (SELECT COUNT(*) FROM vulnerabilities v WHERE v.assessment_id=a.id AND v.severity IN ('critical','high')) AS high_count
                 FROM assessments a JOIN projects p ON p.id=a.project_id"""
        params: tuple = ()
        if project_id:
            sql += " WHERE a.project_id=?"
            params = (project_id,)
        sql += " ORDER BY a.id DESC LIMIT ?"
        return self.query(sql, (*params, limit))

    def previous_assessment(self, project_id: int, before_id: int) -> dict | None:
        return self.one("""SELECT * FROM assessments WHERE project_id=? AND id<? AND status IN ('completed','partial')
                           ORDER BY id DESC LIMIT 1""", (project_id, before_id))

    def delete_assessment(self, assessment_id: int) -> None:
        self.execute("DELETE FROM assessments WHERE id=?", (assessment_id,))

    def set_module_status(self, assessment_id: int, module: str, status: str, items: int | None = None, message: str = "") -> None:
        now = utcnow()
        with self._write_lock:
            self.conn.execute("""INSERT INTO assessment_modules(assessment_id, module, status, started_at, message)
                                 VALUES(?,?,?,?,?) ON CONFLICT(assessment_id, module) DO UPDATE SET status=excluded.status,
                                 message=excluded.message""", (assessment_id, module, status, now, message))
            if status in ("completed", "failed", "skipped"):
                self.conn.execute("UPDATE assessment_modules SET finished_at=? WHERE assessment_id=? AND module=?",
                                  (now, assessment_id, module))
            if items is not None:
                self.conn.execute("UPDATE assessment_modules SET items=? WHERE assessment_id=? AND module=?",
                                  (items, assessment_id, module))
            self.conn.commit()

    def module_statuses(self, assessment_id: int) -> list[dict]:
        return self.query("SELECT * FROM assessment_modules WHERE assessment_id=? ORDER BY id", (assessment_id,))

    # ---------------------------------------------------------------- assets
    def add_domain(self, aid: int, name: str, source: str) -> None:
        self.execute("INSERT OR IGNORE INTO domains(assessment_id, name, source) VALUES(?,?,?)", (aid, name, source))

    def add_subdomain(self, aid: int, domain: str, name: str, source: str, ips: list[str] | None = None,
                      cname: str = "") -> None:
        with self._write_lock:
            row = self.conn.execute("SELECT sources, ips, cname FROM subdomains WHERE assessment_id=? AND name=?",
                                    (aid, name)).fetchone()
            if row is None:
                self.conn.execute("""INSERT INTO subdomains(assessment_id, domain, name, sources, ips, cname, alive)
                                     VALUES(?,?,?,?,?,?,?)""",
                                  (aid, domain, name, source, ",".join(ips or []), cname, int(bool(ips))))
            else:
                sources = sorted(set(filter(None, row["sources"].split(","))) | ({source} if source else set()))
                all_ips = sorted(set(filter(None, row["ips"].split(","))) | set(ips or []))
                self.conn.execute("""UPDATE subdomains SET sources=?, ips=?, cname=?, alive=? WHERE assessment_id=? AND name=?""",
                                  (",".join(sources), ",".join(all_ips), cname or row["cname"], int(bool(all_ips)), aid, name))
            self.conn.commit()

    def add_dns_record(self, aid: int, name: str, rtype: str, value: str) -> None:
        self.execute("INSERT OR IGNORE INTO dns_records(assessment_id, name, rtype, value) VALUES(?,?,?,?)",
                     (aid, name, rtype, value))

    def upsert_ip(self, aid: int, address: str, **fields) -> None:
        with self._write_lock:
            self.conn.execute("INSERT OR IGNORE INTO ip_addresses(assessment_id, address) VALUES(?,?)", (aid, address))
            fields = {k: v for k, v in fields.items() if v not in (None, "")}
            if "hostnames" in fields:
                row = self.conn.execute("SELECT hostnames FROM ip_addresses WHERE assessment_id=? AND address=?",
                                        (aid, address)).fetchone()
                merged = set(filter(None, (row["hostnames"] or "").split(","))) | set(fields["hostnames"].split(","))
                fields["hostnames"] = ",".join(sorted(merged))
            if fields:
                cols = ", ".join(f"{k}=?" for k in fields)
                self.conn.execute(f"UPDATE ip_addresses SET {cols} WHERE assessment_id=? AND address=?",
                                  (*fields.values(), aid, address))
            self.conn.commit()

    def upsert_service(self, aid: int, ip: str, port: int, protocol: str = "tcp", **fields) -> None:
        with self._write_lock:
            self.conn.execute("INSERT OR IGNORE INTO services(assessment_id, ip, port, protocol) VALUES(?,?,?,?)",
                              (aid, ip, port, protocol))
            fields = {k: v for k, v in fields.items() if v not in (None, "")}
            if fields:
                cols = ", ".join(f"{k}=?" for k in fields)
                self.conn.execute(f"UPDATE services SET {cols} WHERE assessment_id=? AND ip=? AND port=? AND protocol=?",
                                  (*fields.values(), aid, ip, port, protocol))
            self.conn.commit()

    def upsert_web_endpoint(self, aid: int, url: str, **fields) -> None:
        for key in ("headers_json", "technologies_json"):
            if key in fields and not isinstance(fields[key], str):
                fields[key] = json.dumps(fields[key])
        with self._write_lock:
            self.conn.execute("INSERT OR IGNORE INTO web_endpoints(assessment_id, url) VALUES(?,?)", (aid, url))
            if fields:
                cols = ", ".join(f"{k}=?" for k in fields)
                self.conn.execute(f"UPDATE web_endpoints SET {cols} WHERE assessment_id=? AND url=?",
                                  (*fields.values(), aid, url))
            self.conn.commit()

    def upsert_tls(self, aid: int, host: str, port: int, **fields) -> None:
        with self._write_lock:
            self.conn.execute("INSERT OR IGNORE INTO tls_results(assessment_id, host, port) VALUES(?,?,?)", (aid, host, port))
            cols = ", ".join(f"{k}=?" for k in fields)
            if fields:
                self.conn.execute(f"UPDATE tls_results SET {cols} WHERE assessment_id=? AND host=? AND port=?",
                                  (*fields.values(), aid, host, port))
            self.conn.commit()

    def add_intel(self, aid: int, kind: str, subject: str, data: Any, source: str = "") -> None:
        self.execute("INSERT INTO intel(assessment_id, kind, subject, data_json, source) VALUES(?,?,?,?,?)",
                     (aid, kind, subject, json.dumps(data, default=str), source))

    def add_relationship(self, aid: int, src_type: str, src: str, rel: str, dst_type: str, dst: str) -> None:
        self.execute("""INSERT OR IGNORE INTO relationships(assessment_id, src_type, src, rel, dst_type, dst)
                        VALUES(?,?,?,?,?,?)""", (aid, src_type, src, rel, dst_type, dst))

    # -------------------------------------------------------- vulnerabilities
    def save_finding(self, aid: int, f: Finding) -> int:
        """Insert or merge a finding. Duplicates from different sources raise confidence (corroboration)."""
        fp = f.fingerprint
        with self._write_lock:
            row = self.conn.execute("SELECT id, sources, confidence, severity, cvss FROM vulnerabilities WHERE assessment_id=? AND fingerprint=?",
                                    (aid, fp)).fetchone()
            if row is None:
                cur = self.conn.execute(
                    """INSERT INTO vulnerabilities(assessment_id, fingerprint, title, severity, cvss, cve, cwe, category,
                       asset, source, sources, confidence, description, remediation, references_json, tags)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (aid, fp, f.title, f.severity, f.cvss, f.cve, f.cwe, f.category, f.asset, f.source, f.source,
                     f.confidence, f.description, f.remediation, json.dumps(f.references), ",".join(f.tags)))
                vid = cur.lastrowid
            else:
                vid = row["id"]
                sources = set(filter(None, row["sources"].split(",")))
                new_source = f.source not in sources
                sources.add(f.source)
                conf = row["confidence"]
                if new_source:   # independent corroboration: noisy-OR combination
                    conf = 1 - (1 - conf) * (1 - f.confidence)
                sev = max(row["severity"], f.severity, key=SEVERITIES.index)
                cvss = max(filter(lambda x: x is not None, [row["cvss"], f.cvss]), default=None)
                self.conn.execute("UPDATE vulnerabilities SET sources=?, confidence=?, severity=?, cvss=? WHERE id=?",
                                  (",".join(sorted(sources)), round(conf, 3), sev, cvss, vid))
            for kind, content in f.evidence:
                self.conn.execute("INSERT INTO evidence(vulnerability_id, kind, content) VALUES(?,?,?)",
                                  (vid, kind, str(content)[:20000]))
            self.conn.commit()
            return vid

    def list_vulnerabilities(self, aid: int | None = None, project_id: int | None = None,
                             source_prefix: str | None = None) -> list[dict]:
        sql = "SELECT v.* FROM vulnerabilities v JOIN assessments a ON a.id=v.assessment_id WHERE 1=1"
        params: list = []
        if aid:
            sql += " AND v.assessment_id=?"
            params.append(aid)
        if project_id:
            sql += " AND a.project_id=?"
            params.append(project_id)
        if source_prefix:
            sql += " AND (v.sources LIKE ? OR v.source LIKE ?)"
            params += [f"%{source_prefix}%", f"{source_prefix}%"]
        sql += """ ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                   WHEN 'low' THEN 3 ELSE 4 END, v.risk_score DESC"""
        return self.query(sql, params)

    def evidence_for(self, vulnerability_id: int) -> list[dict]:
        return self.query("SELECT * FROM evidence WHERE vulnerability_id=? ORDER BY id", (vulnerability_id,))

    # ------------------------------------------------------------- caches
    def cache_get(self, key: str, max_age_days: float) -> Any | None:
        row = self.one("SELECT data_json, fetched_at FROM intel_cache WHERE key=?", (key,))
        if not row:
            return None
        fetched = datetime.strptime(row["fetched_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - fetched > timedelta(days=max_age_days):
            return None
        return json.loads(row["data_json"])

    def cache_put(self, key: str, data: Any) -> None:
        self.execute("INSERT OR REPLACE INTO intel_cache(key, data_json, fetched_at) VALUES(?,?,?)",
                     (key, json.dumps(data, default=str), utcnow()))

    def put_cve(self, rec: dict) -> None:
        self.execute("""INSERT OR REPLACE INTO cve_records(cve_id, published, cvss, severity, vector, description,
                        references_json, source, fetched_at) VALUES(?,?,?,?,?,?,?,?,?)""",
                     (rec["id"], rec.get("published"), rec.get("cvss"), rec.get("severity"), rec.get("vector"),
                      rec.get("description"), json.dumps(rec.get("references", [])), rec.get("source"), utcnow()))

    # ----------------------------------------------------------------- JS
    def add_js_file(self, aid: int | None, url: str, **fields) -> None:
        with self._write_lock:
            self.conn.execute("INSERT OR IGNORE INTO js_files(assessment_id, url) VALUES(?,?)", (aid, url))
            if fields:
                cols = ", ".join(f"{k}=?" for k in fields)
                self.conn.execute(f"UPDATE js_files SET {cols} WHERE assessment_id IS ? AND url=?", (*fields.values(), aid, url))
            self.conn.commit()

    def add_js_finding(self, aid: int | None, script_url: str, kind: str, value: str, context: str = "",
                       line: int = 0, severity: str = "info") -> None:
        self.execute("""INSERT INTO js_findings(assessment_id, script_url, kind, value, context, line, severity)
                        VALUES(?,?,?,?,?,?,?)""", (aid, script_url, kind, value, context[:500], line, severity))

    # ----------------------------------------------------------- monitoring
    def add_monitoring_event(self, project_id: int, aid: int, prev_id: int | None, event_type: str, asset: str,
                             details: str = "", severity: str = "info") -> None:
        self.execute("""INSERT INTO monitoring_events(project_id, assessment_id, previous_assessment_id, event_type,
                        asset, details, severity) VALUES(?,?,?,?,?,?,?)""",
                     (project_id, aid, prev_id, event_type, asset, details, severity))

    def list_events(self, project_id: int | None = None, limit: int = 300) -> list[dict]:
        sql = "SELECT e.*, p.name AS project_name FROM monitoring_events e JOIN projects p ON p.id=e.project_id"
        params: tuple = ()
        if project_id:
            sql += " WHERE e.project_id=?"
            params = (project_id,)
        return self.query(sql + " ORDER BY e.id DESC LIMIT ?", (*params, limit))

    # ------------------------------------------------------------ dashboard
    def stats(self, project_id: int | None = None) -> dict:
        """Counts over each project's *latest completed* assessment, so re-scans are not double counted."""
        latest = """SELECT MAX(id) FROM assessments WHERE status IN ('completed','partial')
                    {} GROUP BY project_id""".format("AND project_id=?" if project_id else "")
        p = (project_id,) if project_id else ()
        ids = [r[0] for r in self.conn.execute(latest, p).fetchall()]
        out = {k: 0 for k in ("domains", "subdomains", "ips", "services", "web", "vulns", "critical", "high",
                              "medium", "low", "info", "assessments", "projects", "assets")}
        out["assessments"] = self.scalar("SELECT COUNT(*) FROM assessments" + (" WHERE project_id=?" if project_id else ""), p) or 0
        out["projects"] = self.scalar("SELECT COUNT(*) FROM projects") or 0
        if not ids:
            return out
        marks = ",".join("?" * len(ids))
        for key, table in (("domains", "domains"), ("subdomains", "subdomains"), ("ips", "ip_addresses"),
                           ("services", "services"), ("web", "web_endpoints"), ("vulns", "vulnerabilities")):
            out[key] = self.scalar(f"SELECT COUNT(*) FROM {table} WHERE assessment_id IN ({marks})", ids) or 0
        for row in self.conn.execute(f"SELECT severity, COUNT(*) FROM vulnerabilities WHERE assessment_id IN ({marks}) GROUP BY severity", ids):
            out[row[0]] = row[1]
        out["assets"] = out["domains"] + out["subdomains"] + out["ips"]
        out["latest_ids"] = ids
        return out


class _nullctx:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_db: Database | None = None


def get_db() -> Database:
    global _db
    if _db is None:
        from app.core.configuration import get_config
        _db = Database(get_config().database_path)
    return _db
