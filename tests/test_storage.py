"""Tests for the endpoint-centric SQLite schema and repository."""

from __future__ import annotations

from agent_gabena.models import CandidateRequest, Endpoint, InsertionPoint, ParamType
from agent_gabena.storage import db as dbmod
from agent_gabena.storage import repository as repo


def _conn():
    conn = dbmod.connect(":memory:")
    dbmod.init_db(conn)
    return conn


def _endpoint(sig="GET ex.com/a", method="GET", host="ex.com", path="/a") -> Endpoint:
    return Endpoint(signature=sig, method=method, host=host, path=path)


def _req(burp_id: int, **kw) -> CandidateRequest:
    base = dict(method="GET", host="ex.com", url="http://ex.com/a", path="/a")
    base.update(kw)
    return CandidateRequest(burp_id=burp_id, **base)


def test_init_db_is_idempotent():
    conn = _conn()
    dbmod.init_db(conn)  # second call must not raise
    assert repo.count_endpoints(conn) == 0
    assert repo.count_requests(conn) == 0


def test_upsert_endpoint_idempotent():
    conn = _conn()
    eid1, created1 = repo.upsert_endpoint(conn, _endpoint())
    eid2, created2 = repo.upsert_endpoint(conn, _endpoint())
    assert created1 is True
    assert created2 is False
    assert eid1 == eid2
    assert repo.count_endpoints(conn) == 1


def test_upsert_request_links_endpoint_and_is_idempotent():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    rid1, created1 = repo.upsert_request(conn, _req(1, in_scope=True), eid)
    rid2, created2 = repo.upsert_request(conn, _req(1, in_scope=True), eid)
    assert created1 is True
    assert created2 is False
    assert rid1 == rid2
    assert repo.count_requests(conn) == 1
    row = conn.execute("SELECT endpoint_id FROM requests WHERE id=?", (rid1,)).fetchone()
    assert row["endpoint_id"] == eid


def test_insertion_point_deduped_across_requests_of_same_endpoint():
    # The core win: the same param seen on many requests of one endpoint is stored once.
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    repo.upsert_request(conn, _req(1), eid)
    repo.upsert_request(conn, _req(2), eid)
    id1, created1 = repo.upsert_insertion_point(
        conn, eid, InsertionPoint(type=ParamType.QUERY, name="x", value="1")
    )
    id2, created2 = repo.upsert_insertion_point(
        conn, eid, InsertionPoint(type=ParamType.QUERY, name="x", value="2")
    )
    assert created1 is True
    assert created2 is False
    assert id1 == id2
    assert repo.count_insertion_points(conn) == 1
    # first-observed sample value is kept
    assert repo.insertion_points_for_endpoint(conn, eid)[0].value == "1"


def test_distinct_json_paths_are_separate_points():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint(sig="POST ex.com/a", method="POST"))
    repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.JSON, name="a", json_path="$.a"))
    repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.JSON, name="b", json_path="$.b"))
    assert repo.count_insertion_points(conn) == 2


def test_same_point_on_different_endpoints_stay_separate():
    conn = _conn()
    e1, _ = repo.upsert_endpoint(conn, _endpoint(sig="GET ex.com/a"))
    e2, _ = repo.upsert_endpoint(conn, _endpoint(sig="GET ex.com/b", path="/b"))
    repo.upsert_insertion_point(conn, e1, InsertionPoint(type=ParamType.QUERY, name="x"))
    repo.upsert_insertion_point(conn, e2, InsertionPoint(type=ParamType.QUERY, name="x"))
    assert repo.count_insertion_points(conn) == 2


def test_needing_params_and_mark_extracted():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    rid, _ = repo.upsert_request(conn, _req(1), eid)
    assert len(repo.requests_needing_params(conn)) == 1
    repo.mark_request_params_extracted(conn, rid, "text/html")
    assert repo.requests_needing_params(conn) == []
    row = conn.execute("SELECT content_type FROM requests WHERE id=?", (rid,)).fetchone()
    assert row["content_type"] == "text/html"


def test_record_finding_and_counts():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    repo.upsert_request(conn, _req(1), eid)
    ipid, _ = repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.QUERY, name="x"))
    task_id = repo.record_scan_task(conn, ipid, "sqli", "done")
    assert isinstance(task_id, int)
    repo.record_finding(conn, task_id, "sqli", vulnerable=True, confidence=0.9,
                        payload="'", evidence="e", reasoning="r", model="m")
    assert repo.count_findings(conn) == 1
    assert repo.findings_by_class(conn) == {"sqli": 1}


def test_request_raw_migration_and_store():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    rid, _ = repo.upsert_request(conn, _req(1), eid)
    assert repo.representative_requests_missing_raw(conn)  # one, no raw yet
    repo.set_request_raw(conn, rid, "cmF3")
    assert repo.representative_requests_missing_raw(conn) == []
    row = conn.execute("SELECT request_raw FROM requests WHERE id=?", (rid,)).fetchone()
    assert row["request_raw"] == "cmF3"


def test_max_burp_id_cursor():
    conn = _conn()
    assert repo.max_burp_id(conn) is None       # empty DB -> full collect
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    repo.upsert_request(conn, _req(7), eid)
    repo.upsert_request(conn, _req(42), eid)
    assert repo.max_burp_id(conn) == 42


def test_sitemap_request_has_null_burp_id_and_source():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    req = CandidateRequest(method="GET", host="ex.com", url="http://ex.com/a", path="/a")
    rid, created = repo.upsert_sitemap_request(conn, req, eid, "cmF3")
    assert created is True
    row = conn.execute("SELECT burp_id, source, request_raw FROM requests WHERE id=?", (rid,)).fetchone()
    assert row["burp_id"] is None
    assert row["source"] == "sitemap"
    assert row["request_raw"] == "cmF3"
    # site-map rows do not poison the proxy incremental cursor
    assert repo.max_burp_id(conn) is None
    # one sitemap representative per endpoint -> re-upsert updates in place
    rid2, created2 = repo.upsert_sitemap_request(conn, req, eid, "bmV3")
    assert created2 is False and rid2 == rid
    assert repo.count_requests(conn) == 1


def test_existing_burp_ids_ignores_null():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    repo.upsert_request(conn, _req(5), eid)
    repo.upsert_sitemap_request(conn, CandidateRequest(method="GET", host="ex.com",
                                                       url="http://ex.com/a", path="/a"), eid, "cmF3")
    assert repo.existing_burp_ids(conn) == {5}


def test_migration_makes_burp_id_nullable():
    # Simulate a pre-existing DB with the OLD schema (burp_id NOT NULL, no source).
    conn = dbmod.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT, signature TEXT NOT NULL UNIQUE,
            method TEXT NOT NULL, host TEXT NOT NULL, path TEXT, first_seen TEXT NOT NULL
        );
        CREATE TABLE requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, burp_id INTEGER NOT NULL UNIQUE,
            endpoint_id INTEGER REFERENCES endpoints(id) ON DELETE CASCADE,
            method TEXT NOT NULL, scheme TEXT, host TEXT NOT NULL, port INTEGER, path TEXT,
            url TEXT NOT NULL, mime_type TEXT, content_type TEXT, status_code INTEGER,
            in_scope INTEGER, params_extracted INTEGER NOT NULL DEFAULT 0,
            first_seen TEXT, ingested_at TEXT NOT NULL
        );
        """
    )
    eid, _ = repo.upsert_endpoint(conn, _endpoint())
    conn.execute(
        "INSERT INTO requests (burp_id, endpoint_id, method, host, url, ingested_at) "
        "VALUES (9, ?, 'GET', 'ex.com', 'http://ex.com/a', 'now')", (eid,)
    )
    conn.commit()

    dbmod.init_db(conn)  # runs migrations: adds source + rebuilds nullable burp_id

    assert dbmod._burp_id_not_null(conn) is False
    assert repo.count_requests(conn) == 1                 # existing row preserved
    assert conn.execute("SELECT burp_id FROM requests").fetchone()["burp_id"] == 9
    # now a NULL-burp_id site-map row can be inserted
    req = CandidateRequest(method="GET", host="ex.com", url="http://ex.com/b", path="/b")
    e2, _ = repo.upsert_endpoint(conn, _endpoint(sig="GET ex.com/b", path="/b"))
    _, created = repo.upsert_sitemap_request(conn, req, e2, "cmF3")
    assert created is True


def test_summaries():
    conn = _conn()
    eid, _ = repo.upsert_endpoint(conn, _endpoint(sig="GET a.com/a", host="a.com"))
    repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.QUERY, name="x"))
    repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.COOKIE, name="sid"))
    assert repo.insertion_points_by_type(conn) == {"query": 1, "cookie": 1}
    assert repo.endpoints_by_host(conn) == {"a.com": 1}
