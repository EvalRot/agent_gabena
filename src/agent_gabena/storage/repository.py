"""Repository: all SQL for the endpoint-centric SQLite tables.

Plain functions over an open connection so the layer is easy to test against an
in-memory database and free of global state. Writes do not commit; callers
commit in batches.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from ..models import CandidateRequest, Endpoint, InsertionPoint, ParamSource, ParamType


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# -- endpoints ----------------------------------------------------------------


def upsert_endpoint(conn: sqlite3.Connection, endpoint: Endpoint) -> tuple[int, bool]:
    """Insert an endpoint by signature, or return the existing one.

    Returns ``(endpoint_id, created)``. Method/host/path are derived from the
    signature, so an existing row needs no update.
    """
    existing = conn.execute(
        "SELECT id FROM endpoints WHERE signature = ?", (endpoint.signature,)
    ).fetchone()
    if existing is not None:
        return int(existing["id"]), False

    cur = conn.execute(
        "INSERT INTO endpoints (signature, method, host, path, first_seen) VALUES (?, ?, ?, ?, ?)",
        (endpoint.signature, endpoint.method, endpoint.host, endpoint.path, _now()),
    )
    return int(cur.lastrowid), True


def endpoints_for_x8(
    conn: sqlite3.Connection,
    hosts: list[str] | None = None,
    limit: int | None = None,
    rescan: bool = False,
) -> list[sqlite3.Row]:
    """Endpoints to run x8 against, each with a representative request.

    Default: only endpoints not yet x8-scanned (``x8_status='pending'``). With
    ``rescan=True`` all endpoints are returned. The representative request is the
    earliest-collected one for the endpoint (its ``url`` drives x8).
    """
    where = []
    params: list[Any] = []
    if not rescan:
        where.append("e.x8_status = 'pending'")
    if hosts:
        where.append(f"e.host IN ({','.join('?' * len(hosts))})")
        params.extend(hosts)
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    limit_sql = f"LIMIT {int(limit)}" if limit else ""
    sql = f"""
        SELECT e.id AS endpoint_id, e.method AS method,
               r.burp_id AS burp_id, r.url AS url, r.request_raw AS request_raw
        FROM endpoints e
        JOIN requests r ON r.id = (
            SELECT id FROM requests WHERE endpoint_id = e.id
            ORDER BY (request_raw IS NULL), id LIMIT 1
        )
        {where_sql}
        ORDER BY e.id
        {limit_sql}
    """
    return conn.execute(sql, params).fetchall()


def mark_endpoint_x8(
    conn: sqlite3.Connection, endpoint_id: int, status: str, found: int | None = None
) -> None:
    """Record the outcome of an x8 run on an endpoint (done/error)."""
    conn.execute(
        "UPDATE endpoints SET x8_status=?, x8_scanned_at=?, x8_found=? WHERE id=?",
        (status, _now(), found, endpoint_id),
    )


# -- requests -----------------------------------------------------------------


def upsert_request(
    conn: sqlite3.Connection, req: CandidateRequest, endpoint_id: int
) -> tuple[int, bool]:
    """Insert a request (or update its metadata if ``burp_id`` exists).

    Returns ``(request_id, created)``. On update the ``params_extracted`` flag is
    preserved so re-runs do not re-fetch insertion points already collected.
    """
    existing = conn.execute(
        "SELECT id FROM requests WHERE burp_id = ?", (req.burp_id,)
    ).fetchone()
    in_scope = None if req.in_scope is None else int(req.in_scope)

    if existing is not None:
        conn.execute(
            """
            UPDATE requests SET
                endpoint_id=?, method=?, scheme=?, host=?, port=?, path=?, url=?,
                mime_type=?, content_type=?, status_code=?, in_scope=?
            WHERE burp_id=?
            """,
            (
                endpoint_id, req.method, req.scheme, req.host, req.port, req.path,
                req.url, req.mime_type, req.content_type, req.status_code, in_scope,
                req.burp_id,
            ),
        )
        return int(existing["id"]), False

    now = _now()
    cur = conn.execute(
        """
        INSERT INTO requests
            (burp_id, endpoint_id, method, scheme, host, port, path, url,
             mime_type, content_type, status_code, in_scope, params_extracted,
             first_seen, ingested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            req.burp_id, endpoint_id, req.method, req.scheme, req.host, req.port,
            req.path, req.url, req.mime_type, req.content_type, req.status_code,
            in_scope, now, now,
        ),
    )
    return int(cur.lastrowid), True


def upsert_sitemap_request(
    conn: sqlite3.Connection, req: CandidateRequest, endpoint_id: int, request_raw: str | None
) -> tuple[int, bool]:
    """Insert (or update) the site-map representative request for an endpoint.

    Site-map entries have no Burp id, so they are keyed by endpoint + source: one
    ``source='sitemap'`` request per endpoint. ``burp_id`` is NULL and
    ``params_extracted`` is set (params are supplied inline, no get-by-id follow-up).
    Returns ``(request_id, created)``.
    """
    in_scope = None if req.in_scope is None else int(req.in_scope)
    existing = conn.execute(
        "SELECT id FROM requests WHERE endpoint_id=? AND source='sitemap' LIMIT 1",
        (endpoint_id,),
    ).fetchone()

    if existing is not None:
        conn.execute(
            """
            UPDATE requests SET
                method=?, scheme=?, host=?, port=?, path=?, url=?,
                mime_type=?, content_type=?, status_code=?, in_scope=?, request_raw=?
            WHERE id=?
            """,
            (
                req.method, req.scheme, req.host, req.port, req.path, req.url,
                req.mime_type, req.content_type, req.status_code, in_scope, request_raw,
                int(existing["id"]),
            ),
        )
        return int(existing["id"]), False

    now = _now()
    cur = conn.execute(
        """
        INSERT INTO requests
            (burp_id, endpoint_id, method, scheme, host, port, path, url,
             mime_type, content_type, request_raw, status_code, in_scope, source,
             params_extracted, first_seen, ingested_at)
        VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'sitemap', 1, ?, ?)
        """,
        (
            endpoint_id, req.method, req.scheme, req.host, req.port, req.path, req.url,
            req.mime_type, req.content_type, request_raw, req.status_code, in_scope,
            now, now,
        ),
    )
    return int(cur.lastrowid), True


def requests_needing_params(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Requests whose insertion points have not been extracted yet."""
    return conn.execute(
        "SELECT id, burp_id, endpoint_id, method, host, path "
        "FROM requests WHERE params_extracted = 0"
    ).fetchall()


def mark_request_params_extracted(
    conn: sqlite3.Connection, request_id: int, content_type: str | None = None
) -> None:
    """Flag a request as processed (insertion points pulled from it)."""
    if content_type is not None:
        conn.execute(
            "UPDATE requests SET content_type=?, params_extracted=1 WHERE id=?",
            (content_type, request_id),
        )
    else:
        conn.execute(
            "UPDATE requests SET params_extracted=1 WHERE id=?", (request_id,)
        )


def existing_burp_ids(conn: sqlite3.Connection) -> set[int]:
    rows = conn.execute("SELECT burp_id FROM requests WHERE burp_id IS NOT NULL").fetchall()
    return {int(r["burp_id"]) for r in rows}


def max_burp_id(conn: sqlite3.Connection) -> int | None:
    """Highest Burp history id stored, or None if empty.

    This is the incremental-collection cursor: on the next run, pass it as
    ``id_gt`` to fetch only items newer than everything already collected.
    """
    row = conn.execute("SELECT MAX(burp_id) AS m FROM requests").fetchone()
    return int(row["m"]) if row["m"] is not None else None


# -- insertion points ---------------------------------------------------------


def upsert_insertion_point(
    conn: sqlite3.Connection, endpoint_id: int, ip: InsertionPoint
) -> tuple[int, bool]:
    """Insert an insertion point on an endpoint, deduped.

    Returns ``(insertion_point_id, created)``. Uniqueness is
    (endpoint_id, type, name, json_path); an already-present point keeps its
    first-observed ``sample_value`` (idempotent across duplicate requests).
    """
    json_path = ip.json_path or ""
    existing = conn.execute(
        "SELECT id FROM insertion_points "
        "WHERE endpoint_id=? AND type=? AND name=? AND json_path=?",
        (endpoint_id, ip.type.value, ip.name, json_path),
    ).fetchone()
    if existing is not None:
        return int(existing["id"]), False

    cur = conn.execute(
        """
        INSERT INTO insertion_points
            (endpoint_id, type, name, json_path, sample_value, label, source)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (endpoint_id, ip.type.value, ip.name, json_path, ip.value, ip.label, ip.source.value),
    )
    return int(cur.lastrowid), True


def insertion_points_for_endpoint(
    conn: sqlite3.Connection, endpoint_id: int
) -> list[InsertionPoint]:
    rows = conn.execute(
        "SELECT type, name, sample_value, json_path, label, source "
        "FROM insertion_points WHERE endpoint_id=?",
        (endpoint_id,),
    ).fetchall()
    return [
        InsertionPoint(
            type=ParamType(r["type"]),
            name=r["name"],
            value=r["sample_value"],
            json_path=r["json_path"] or None,
            label=r["label"],
            source=ParamSource(r["source"]),
        )
        for r in rows
    ]


# -- summaries (for `status`) -------------------------------------------------


def count_endpoints(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM endpoints").fetchone()["n"])


def count_requests(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM requests").fetchone()["n"])


def count_insertion_points(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM insertion_points").fetchone()["n"])


def insertion_points_by_type(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT type, COUNT(*) AS n FROM insertion_points GROUP BY type ORDER BY n DESC"
    ).fetchall()
    return {r["type"]: int(r["n"]) for r in rows}


def endpoints_by_host(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT host, COUNT(*) AS n FROM endpoints GROUP BY host ORDER BY n DESC"
    ).fetchall()
    return {r["host"]: int(r["n"]) for r in rows}


def scan_tasks_by_status(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT status, COUNT(*) AS n FROM scan_tasks GROUP BY status"
    ).fetchall()
    return {r["status"]: int(r["n"]) for r in rows}


def scan_coverage_by_class(conn: sqlite3.Connection) -> dict[str, dict[str, int]]:
    """{vuln_class: {status: count}} over scan_tasks."""
    rows = conn.execute(
        "SELECT vuln_class, status, COUNT(*) AS n FROM scan_tasks GROUP BY vuln_class, status"
    ).fetchall()
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        out.setdefault(r["vuln_class"], {})[r["status"]] = int(r["n"])
    return out


def select_scan_candidates(
    conn: sqlite3.Connection,
    vuln_class: str,
    applicable_types: list[str],
    *,
    hosts: list[str] | None = None,
    limit: int | None = None,
    rescan: bool = False,
    retry_errors: bool = False,
) -> list[sqlite3.Row]:
    """Insertion points to scan for *vuln_class*, selected directly (no planner).

    Applicable by type, joined to a representative request. Coverage filter:
    default = points with no scan_task for the class; ``retry_errors`` also
    includes errored ones; ``rescan`` includes everything (re-scan).
    """
    if not applicable_types:
        return []
    where = [f"ip.type IN ({','.join('?' * len(applicable_types))})"]
    params: list[Any] = list(applicable_types)
    if hosts:
        where.append(f"e.host IN ({','.join('?' * len(hosts))})")
        params.extend(hosts)
    if rescan:
        pass  # all applicable points
    elif retry_errors:
        where.append("(t.id IS NULL OR t.status = 'error')")
    else:
        where.append("t.id IS NULL")
    limit_sql = f"LIMIT {int(limit)}" if limit else ""
    sql = f"""
        SELECT ip.id AS insertion_point_id, ip.type AS type, ip.name AS name,
               ip.json_path AS json_path, ip.sample_value AS sample_value,
               e.id AS endpoint_id, e.method AS method,
               r.burp_id AS burp_id, r.url AS url, r.request_raw AS request_raw,
               r.scheme AS scheme, r.host AS host, r.port AS port,
               t.status AS task_status
        FROM insertion_points ip
        JOIN endpoints e ON e.id = ip.endpoint_id
        JOIN requests  r ON r.id = (
            SELECT id FROM requests WHERE endpoint_id = e.id ORDER BY id LIMIT 1
        )
        LEFT JOIN scan_tasks t ON t.insertion_point_id = ip.id AND t.vuln_class = ?
        WHERE {' AND '.join(where)}
        ORDER BY ip.id
        {limit_sql}
    """
    return conn.execute(sql, [vuln_class, *params]).fetchall()


def representative_requests_missing_raw(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """The representative (earliest) request of each endpoint that lacks stored raw bytes."""
    return conn.execute(
        """
        SELECT r.id AS request_id, r.burp_id AS burp_id
        FROM endpoints e
        JOIN requests r ON r.id = (
            SELECT id FROM requests WHERE endpoint_id = e.id ORDER BY id LIMIT 1
        )
        WHERE r.request_raw IS NULL
        """
    ).fetchall()


def set_request_raw(conn: sqlite3.Connection, request_id: int, request_raw: str) -> None:
    conn.execute("UPDATE requests SET request_raw=? WHERE id=?", (request_raw, request_id))


def record_scan_task(
    conn: sqlite3.Connection,
    insertion_point_id: int,
    vuln_class: str,
    status: str,
    error: str | None = None,
) -> int:
    """Write/upsert a completed scan unit's status (done/error); return its id. Bumps attempts."""
    now = _now()
    conn.execute(
        """
        INSERT INTO scan_tasks
            (insertion_point_id, vuln_class, status, attempts, last_error, created_at, updated_at)
        VALUES (?, ?, ?, 1, ?, ?, ?)
        ON CONFLICT(insertion_point_id, vuln_class) DO UPDATE SET
            status=excluded.status,
            attempts=scan_tasks.attempts + 1,
            last_error=excluded.last_error,
            updated_at=excluded.updated_at
        """,
        (insertion_point_id, vuln_class, status, error, now, now),
    )
    row = conn.execute(
        "SELECT id FROM scan_tasks WHERE insertion_point_id=? AND vuln_class=?",
        (insertion_point_id, vuln_class),
    ).fetchone()
    return int(row["id"])


def record_finding(
    conn: sqlite3.Connection,
    scan_task_id: int,
    vuln_class: str,
    *,
    vulnerable: bool,
    confidence: float | None,
    payload: str | None,
    evidence: str = "",
    reasoning: str = "",
    model: str | None = None,
) -> int:
    """Store a verdict from the oracle (typically only positives)."""
    cur = conn.execute(
        """
        INSERT INTO findings
            (scan_task_id, vuln_class, vulnerable, confidence, payload, evidence, reasoning, model, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (scan_task_id, vuln_class, int(vulnerable), confidence, payload, evidence, reasoning, model, _now()),
    )
    return int(cur.lastrowid)


def count_findings(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"])


def findings_by_class(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT vuln_class, COUNT(*) AS n FROM findings WHERE vulnerable=1 GROUP BY vuln_class"
    ).fetchall()
    return {r["vuln_class"]: int(r["n"]) for r in rows}


def endpoints_x8_by_status(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT x8_status, COUNT(*) AS n FROM endpoints GROUP BY x8_status"
    ).fetchall()
    return {r["x8_status"]: int(r["n"]) for r in rows}


def insertion_points_by_source(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT source, COUNT(*) AS n FROM insertion_points GROUP BY source ORDER BY n DESC"
    ).fetchall()
    return {r["source"]: int(r["n"]) for r in rows}
