PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    value TEXT NOT NULL,
    type TEXT NOT NULL,
    authorized INTEGER NOT NULL DEFAULT 0,
    notes TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(project_id, value)
);

CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    mode TEXT NOT NULL,                 -- passive | active | hybrid
    status TEXT NOT NULL DEFAULT 'pending',
    started_at TEXT,
    finished_at TEXT,
    risk_score REAL DEFAULT 0,
    risk_rating TEXT DEFAULT '',
    config_json TEXT DEFAULT '{}',
    summary_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS assessment_modules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    module TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    started_at TEXT,
    finished_at TEXT,
    items INTEGER DEFAULT 0,
    message TEXT DEFAULT '',
    UNIQUE(assessment_id, module)
);

CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    source TEXT DEFAULT '',
    UNIQUE(assessment_id, name)
);

CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    name TEXT NOT NULL,
    sources TEXT DEFAULT '',
    ips TEXT DEFAULT '',
    cname TEXT DEFAULT '',
    alive INTEGER DEFAULT 0,
    UNIQUE(assessment_id, name)
);

CREATE TABLE IF NOT EXISTS dns_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    rtype TEXT NOT NULL,
    value TEXT NOT NULL,
    UNIQUE(assessment_id, name, rtype, value)
);

CREATE TABLE IF NOT EXISTS ip_addresses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    ptr TEXT DEFAULT '',
    asn TEXT DEFAULT '',
    asn_org TEXT DEFAULT '',
    cidr TEXT DEFAULT '',
    country TEXT DEFAULT '',
    hostnames TEXT DEFAULT '',
    UNIQUE(assessment_id, address)
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT DEFAULT 'tcp',
    service TEXT DEFAULT '',
    product TEXT DEFAULT '',
    version TEXT DEFAULT '',
    banner TEXT DEFAULT '',
    cpe TEXT DEFAULT '',
    source TEXT DEFAULT '',
    UNIQUE(assessment_id, ip, port, protocol)
);

CREATE TABLE IF NOT EXISTS web_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    host TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    status INTEGER,
    title TEXT DEFAULT '',
    server TEXT DEFAULT '',
    content_type TEXT DEFAULT '',
    length INTEGER DEFAULT 0,
    final_url TEXT DEFAULT '',
    headers_json TEXT DEFAULT '{}',
    technologies_json TEXT DEFAULT '[]',
    header_score INTEGER DEFAULT 0,
    UNIQUE(assessment_id, url)
);

CREATE TABLE IF NOT EXISTS tls_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocols TEXT DEFAULT '',
    cipher TEXT DEFAULT '',
    subject TEXT DEFAULT '',
    issuer TEXT DEFAULT '',
    not_after TEXT DEFAULT '',
    days_left INTEGER,
    sans TEXT DEFAULT '',
    key_info TEXT DEFAULT '',
    grade TEXT DEFAULT '',
    UNIQUE(assessment_id, host, port)
);

CREATE TABLE IF NOT EXISTS intel (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,             -- whois | certificate | history | asn ...
    subject TEXT NOT NULL,
    data_json TEXT NOT NULL,
    source TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss REAL,
    cve TEXT DEFAULT '',
    cwe TEXT DEFAULT '',
    category TEXT DEFAULT '',
    asset TEXT NOT NULL,
    source TEXT DEFAULT '',
    sources TEXT DEFAULT '',
    confidence REAL DEFAULT 0.5,
    risk_score REAL DEFAULT 0,
    description TEXT DEFAULT '',
    remediation TEXT DEFAULT '',
    references_json TEXT DEFAULT '[]',
    tags TEXT DEFAULT '',
    status TEXT DEFAULT 'open',
    created_at TEXT DEFAULT (datetime('now')),
    UNIQUE(assessment_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS cve_records (
    cve_id TEXT PRIMARY KEY,
    published TEXT,
    cvss REAL,
    severity TEXT,
    vector TEXT,
    description TEXT,
    references_json TEXT DEFAULT '[]',
    source TEXT,
    fetched_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS intel_cache (
    key TEXT PRIMARY KEY,
    data_json TEXT NOT NULL,
    fetched_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS js_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER REFERENCES assessments(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    page TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    sha256 TEXT DEFAULT '',
    source_map TEXT DEFAULT '',
    libraries TEXT DEFAULT '',
    UNIQUE(assessment_id, url)
);

CREATE TABLE IF NOT EXISTS js_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER REFERENCES assessments(id) ON DELETE CASCADE,
    script_url TEXT NOT NULL,
    kind TEXT NOT NULL,          -- endpoint | domain | secret | sink | sourcemap | library | config
    value TEXT NOT NULL,
    context TEXT DEFAULT '',
    line INTEGER DEFAULT 0,
    severity TEXT DEFAULT 'info'
);

CREATE TABLE IF NOT EXISTS binary_analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    format TEXT DEFAULT '',
    arch TEXT DEFAULT '',
    risk_score REAL DEFAULT 0,
    result_json TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    src_type TEXT NOT NULL,
    src TEXT NOT NULL,
    rel TEXT NOT NULL,
    dst_type TEXT NOT NULL,
    dst TEXT NOT NULL,
    UNIQUE(assessment_id, src_type, src, rel, dst_type, dst)
);

CREATE TABLE IF NOT EXISTS monitoring_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    interval_hours REAL NOT NULL,
    mode TEXT NOT NULL,
    modules_json TEXT DEFAULT '[]',
    next_run TEXT,
    last_run TEXT,
    enabled INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS monitoring_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    assessment_id INTEGER REFERENCES assessments(id) ON DELETE CASCADE,
    previous_assessment_id INTEGER,
    event_type TEXT NOT NULL,
    asset TEXT NOT NULL,
    details TEXT DEFAULT '',
    severity TEXT DEFAULT 'info',
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_vuln_assessment ON vulnerabilities(assessment_id, severity);
CREATE INDEX IF NOT EXISTS idx_services_assessment ON services(assessment_id);
CREATE INDEX IF NOT EXISTS idx_sub_assessment ON subdomains(assessment_id);
CREATE INDEX IF NOT EXISTS idx_events_project ON monitoring_events(project_id, created_at);
