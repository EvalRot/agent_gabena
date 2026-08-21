"""SQLite connection and schema (endpoint-centric).

The model separates the logical **endpoint** from the raw proxy **requests** that
hit it, and hangs **insertion points** off the endpoint so each injectable point
is stored exactly once no matter how many times the endpoint appears in history.
The scan unit is the insertion point; ``scan_tasks`` references it directly.

The schema covers all three pipeline phases so later steps need no migration.
``init_db`` is idempotent (``CREATE TABLE IF NOT EXISTS``).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
-- Logical endpoints: one row per METHOD+host+path (dedup key = signature).
CREATE TABLE IF NOT EXISTS endpoints (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    signature     TEXT    NOT NULL UNIQUE,   -- "METHOD host/path" (query stripped)
    method        TEXT    NOT NULL,
    host          TEXT    NOT NULL,
    path          TEXT,
    first_seen    TEXT    NOT NULL,
    x8_status     TEXT    NOT NULL DEFAULT 'pending',  -- pending|done|error (x8 param discovery)
    x8_scanned_at TEXT,
    x8_found      INTEGER
);
CREATE INDEX IF NOT EXISTS idx_endpoints_host ON endpoints(host);

-- Raw proxy-history entries. Many requests may map to one endpoint; each keeps
-- its Burp id so the full baseline request/response can be fetched for scanning.
CREATE TABLE IF NOT EXISTS requests (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    burp_id        INTEGER UNIQUE,          -- Burp history id; NULL for non-history sources (site map)
    endpoint_id    INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
    method         TEXT    NOT NULL,
    scheme         TEXT,
    host           TEXT    NOT NULL,
    port           INTEGER,
    path           TEXT,
    url            TEXT    NOT NULL,
    mime_type      TEXT,
    content_type   TEXT,
    request_raw    TEXT,                   -- base64 of raw request bytes (project-independent replay)
    status_code    INTEGER,
    in_scope       INTEGER,                -- 0/1
    source         TEXT    NOT NULL DEFAULT 'history',  -- history|sitemap (how the request was collected)
    params_extracted INTEGER NOT NULL DEFAULT 0,
    first_seen     TEXT,
    ingested_at    TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_requests_endpoint ON requests(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_requests_host     ON requests(host);

-- Insertion points: one row per (endpoint, point). Deduped across all requests
-- of the endpoint. This is the scan unit.
CREATE TABLE IF NOT EXISTS insertion_points (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id  INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    type         TEXT    NOT NULL,         -- query|body|json|xml|cookie|header|path
    name         TEXT    NOT NULL,
    json_path    TEXT    NOT NULL DEFAULT '',  -- '' when N/A (keeps UNIQUE stable)
    sample_value TEXT,                      -- representative value (first observed)
    label        TEXT,
    source       TEXT    NOT NULL DEFAULT 'history',  -- history|x8 (how it was discovered)
    UNIQUE(endpoint_id, type, name, json_path)
);
CREATE INDEX IF NOT EXISTS idx_insertion_points_endpoint ON insertion_points(endpoint_id);

-- Coverage tracking: one row per (insertion_point, vuln_class) unit of scan work.
CREATE TABLE IF NOT EXISTS scan_tasks (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    insertion_point_id INTEGER NOT NULL REFERENCES insertion_points(id) ON DELETE CASCADE,
    vuln_class         TEXT    NOT NULL,
    status             TEXT    NOT NULL DEFAULT 'pending',  -- pending|running|done|error|skipped
    attempts           INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT,
    created_at         TEXT    NOT NULL,
    updated_at         TEXT,
    UNIQUE(insertion_point_id, vuln_class)
);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_status ON scan_tasks(status);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_class  ON scan_tasks(vuln_class);

-- Payload sends (phase 2): one row per modified request sent through Burp.
CREATE TABLE IF NOT EXISTS attempts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_task_id     INTEGER NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    payload          TEXT,
    modified_burp_id INTEGER,
    response_status  INTEGER,
    response_len     INTEGER,
    response_time_ms INTEGER,
    signal_json      TEXT,
    created_at       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(scan_task_id);

-- Findings (phase 3): verdicts produced by the LLM oracle.
CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_task_id INTEGER NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    vuln_class   TEXT    NOT NULL,
    vulnerable   INTEGER NOT NULL,            -- 0/1
    confidence   REAL,
    payload      TEXT,
    evidence     TEXT,
    reasoning    TEXT,
    model        TEXT,
    created_at   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(scan_task_id);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open a SQLite connection with row access by name and FK enforcement."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _apply_migrations(conn: sqlite3.Connection) -> None:
    """Add columns introduced after the initial schema to pre-existing DBs.

    ``CREATE TABLE IF NOT EXISTS`` never alters an existing table, so new columns
    must be added explicitly. Each is guarded by a column-existence check, so
    this is idempotent and a no-op for a freshly created database.
    """
    ep = _columns(conn, "endpoints")
    if "x8_status" not in ep:
        conn.execute("ALTER TABLE endpoints ADD COLUMN x8_status TEXT NOT NULL DEFAULT 'pending'")
    if "x8_scanned_at" not in ep:
        conn.execute("ALTER TABLE endpoints ADD COLUMN x8_scanned_at TEXT")
    if "x8_found" not in ep:
        conn.execute("ALTER TABLE endpoints ADD COLUMN x8_found INTEGER")

    ip = _columns(conn, "insertion_points")
    if "source" not in ip:
        conn.execute("ALTER TABLE insertion_points ADD COLUMN source TEXT NOT NULL DEFAULT 'history'")

    rq = _columns(conn, "requests")
    if "request_raw" not in rq:
        conn.execute("ALTER TABLE requests ADD COLUMN request_raw TEXT")
    if "source" not in rq:
        conn.execute("ALTER TABLE requests ADD COLUMN source TEXT NOT NULL DEFAULT 'history'")

    # burp_id was originally NOT NULL; site-map requests have no Burp id, so it must
    # become nullable. SQLite cannot drop a NOT NULL constraint via ALTER, so rebuild
    # the table once (nothing FK-references requests, so this is safe).
    if _burp_id_not_null(conn):
        _rebuild_requests_nullable_burp_id(conn)

    # Index on x8_status must be created after the column is guaranteed to exist.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_endpoints_x8_status ON endpoints(x8_status)")


def _burp_id_not_null(conn: sqlite3.Connection) -> bool:
    for r in conn.execute("PRAGMA table_info(requests)").fetchall():
        if r["name"] == "burp_id":
            return bool(r["notnull"])
    return False


def _rebuild_requests_nullable_burp_id(conn: sqlite3.Connection) -> None:
    """Rebuild `requests` so burp_id is nullable, preserving all rows and ids."""
    conn.executescript(
        """
        CREATE TABLE requests_new (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            burp_id        INTEGER UNIQUE,
            endpoint_id    INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
            method         TEXT    NOT NULL,
            scheme         TEXT,
            host           TEXT    NOT NULL,
            port           INTEGER,
            path           TEXT,
            url            TEXT    NOT NULL,
            mime_type      TEXT,
            content_type   TEXT,
            request_raw    TEXT,
            status_code    INTEGER,
            in_scope       INTEGER,
            source         TEXT    NOT NULL DEFAULT 'history',
            params_extracted INTEGER NOT NULL DEFAULT 0,
            first_seen     TEXT,
            ingested_at    TEXT    NOT NULL
        );
        INSERT INTO requests_new
            (id, burp_id, endpoint_id, method, scheme, host, port, path, url,
             mime_type, content_type, request_raw, status_code, in_scope, source,
             params_extracted, first_seen, ingested_at)
        SELECT
            id, burp_id, endpoint_id, method, scheme, host, port, path, url,
            mime_type, content_type, request_raw, status_code, in_scope, source,
            params_extracted, first_seen, ingested_at
        FROM requests;
        DROP TABLE requests;
        ALTER TABLE requests_new RENAME TO requests;
        CREATE INDEX IF NOT EXISTS idx_requests_endpoint ON requests(endpoint_id);
        CREATE INDEX IF NOT EXISTS idx_requests_host     ON requests(host);
        """
    )


def init_db(conn: sqlite3.Connection) -> None:
    """Create the schema if absent and apply column migrations. Idempotent."""
    conn.executescript(SCHEMA)
    _apply_migrations(conn)
    conn.commit()
