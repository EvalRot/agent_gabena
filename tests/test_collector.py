"""Tests for the collection pipeline using a fake MCP client (no Burp needed)."""

from __future__ import annotations

from typing import Any

from agent_gabena.collect import collect
from agent_gabena.config import Config
from agent_gabena.storage import db as dbmod
from agent_gabena.storage import repository as repo

# id 1 and 2 are the SAME endpoint (GET /a) with the same param `x`;
# id 3 is a different endpoint (POST /login) with two json points.
ITEMS = [
    {"id": 1, "method": "GET", "host": "ex.com", "port": 443, "protocol": "https",
     "url": "https://ex.com/a?x=1", "path": "/a", "mimeType": "HTML", "statusCode": 200, "inScope": True},
    {"id": 2, "method": "GET", "host": "ex.com", "port": 443, "protocol": "https",
     "url": "https://ex.com/a?x=2", "path": "/a", "mimeType": "HTML", "statusCode": 200, "inScope": True},
    {"id": 3, "method": "POST", "host": "ex.com", "port": 443, "protocol": "https",
     "url": "https://ex.com/login", "path": "/login", "mimeType": "JSON", "statusCode": 200, "inScope": True},
]

PARAMS = {
    1: {"id": 1, "params": [{"type": "query", "name": "x", "value": "1", "label": "query x"}]},
    2: {"id": 2, "params": [{"type": "query", "name": "x", "value": "2", "label": "query x"}]},
    3: {"id": 3, "contentType": "application/json", "params": [
        {"type": "json", "name": "user", "value": "a", "jsonPath": "$.user", "label": "json user"},
        {"type": "json", "name": "pass", "value": "b", "jsonPath": "$.pass", "label": "json pass"},
    ]},
}


class FakeClient:
    def __init__(self, items, params):
        self.items = items
        self.params = params
        self.param_calls = 0
        self.raw_calls = 0

    async def iter_proxy_history(self, page_size: int = 200, **filters: Any):
        id_gt = filters.get("id_gt")
        for item in self.items:
            if id_gt is not None and item["id"] <= id_gt:
                continue
            yield item

    async def proxy_history_get_params(self, id: int):
        self.param_calls += 1
        return self.params[id]

    async def proxy_history_get(self, id: int, **opts):
        self.raw_calls += 1
        return {"id": id, "request_raw": {"encoding": "base64", "content": "R0VUIC8gSFRUUC8xLjE="}}


def _conn():
    conn = dbmod.connect(":memory:")
    dbmod.init_db(conn)
    return conn


async def test_collect_populates_endpoints_requests_points():
    conn = _conn()
    client = FakeClient(ITEMS, PARAMS)
    stats = await collect(Config(), conn, client)

    assert stats.requests_seen == 3
    assert stats.requests_new == 3
    assert stats.endpoints_new == 2
    assert repo.count_endpoints(conn) == 2      # GET /a and POST /login
    assert repo.count_requests(conn) == 3
    # x is deduped across id 1 & 2 -> 3 points total (x, user, pass), not 4.
    assert repo.count_insertion_points(conn) == 3
    assert stats.insertion_points_new == 3
    assert client.param_calls == 3
    # raw stored for each endpoint's representative request (2 endpoints)
    assert stats.raw_stored == 2
    assert repo.representative_requests_missing_raw(conn) == []


async def test_collect_dedups_shared_param_across_requests():
    conn = _conn()
    await collect(Config(), conn, FakeClient(ITEMS, PARAMS))

    row = conn.execute("SELECT id FROM endpoints WHERE signature=?", ("GET ex.com/a",)).fetchone()
    points = repo.insertion_points_for_endpoint(conn, row["id"])
    assert len(points) == 1
    assert points[0].name == "x"


async def test_collect_rerun_is_idempotent():
    conn = _conn()
    client = FakeClient(ITEMS, PARAMS)
    await collect(Config(), conn, client)
    calls_after_first = client.param_calls

    stats2 = await collect(Config(), conn, client)
    assert stats2.requests_new == 0
    assert stats2.endpoints_new == 0
    assert stats2.insertion_points_new == 0
    assert repo.count_endpoints(conn) == 2
    assert repo.count_insertion_points(conn) == 3
    # Requests already extracted -> no repeated get_params calls.
    assert client.param_calls == calls_after_first


async def test_collect_limit_stops_early():
    conn = _conn()
    stats = await collect(Config(), conn, FakeClient(ITEMS, PARAMS), limit=1)
    assert stats.requests_seen == 1
    assert repo.count_requests(conn) == 1


async def test_since_id_lists_only_newer_items():
    conn = _conn()
    stats = await collect(Config(), conn, FakeClient(ITEMS, PARAMS), since_id=2)
    assert stats.requests_seen == 1          # only id 3 (> 2)
    assert repo.count_requests(conn) == 1
    assert conn.execute("SELECT burp_id FROM requests").fetchone()["burp_id"] == 3


async def test_incremental_cursor_skips_already_collected():
    conn = _conn()
    client = FakeClient(ITEMS, PARAMS)
    await collect(Config(), conn, client)                 # ingest ids 1,2,3
    assert repo.max_burp_id(conn) == 3

    # Resume from the stored cursor: nothing newer than id 3 exists.
    stats = await collect(Config(), conn, client, since_id=repo.max_burp_id(conn))
    assert stats.requests_seen == 0
    assert stats.requests_new == 0
    assert repo.count_requests(conn) == 3
