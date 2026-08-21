"""Tests for the site-map collector using a fake MCP client (no Burp needed)."""

from __future__ import annotations

from typing import Any

from agent_gabena.collect import collect_sitemap
from agent_gabena.config import Config
from agent_gabena.storage import db as dbmod
from agent_gabena.storage import repository as repo

# Two entries on the SAME endpoint (GET /a, query stripped) + one POST /login.
ITEMS = [
    {"method": "GET", "host": "ex.com", "port": 443, "protocol": "https",
     "url": "https://ex.com/a?x=1", "path": "/a", "mimeType": "HTML", "statusCode": 200,
     "inScope": True, "request_raw": {"encoding": "base64", "content": "cmF3MQ=="},
     "params": [{"type": "query", "name": "x", "value": "1", "label": "query x"}]},
    {"method": "GET", "host": "ex.com", "port": 443, "protocol": "https",
     "url": "https://ex.com/a?x=2", "path": "/a", "mimeType": "HTML", "statusCode": 200,
     "inScope": True, "request_raw": {"encoding": "base64", "content": "cmF3Mg=="},
     "params": [{"type": "query", "name": "x", "value": "2", "label": "query x"}]},
    {"method": "POST", "host": "ex.com", "port": 443, "protocol": "https",
     "url": "https://ex.com/login", "path": "/login", "mimeType": "JSON", "statusCode": 200,
     "inScope": True, "contentType": "application/json",
     "request_raw": {"encoding": "base64", "content": "cG9zdA=="},
     "params": [
         {"type": "json", "name": "user", "value": "a", "jsonPath": "$.user", "label": "json user"},
         {"type": "json", "name": "pass", "value": "b", "jsonPath": "$.pass", "label": "json pass"},
     ]},
]


class FakeClient:
    def __init__(self, items):
        self.items = items
        self.filters_seen: dict[str, Any] = {}

    async def iter_site_map(self, page_size: int = 50, **filters: Any):
        self.filters_seen = filters
        hosts = filters.get("hosts")
        for item in self.items:
            if hosts and item["host"] not in hosts:
                continue
            yield item


def _conn():
    conn = dbmod.connect(":memory:")
    dbmod.init_db(conn)
    return conn


async def test_sitemap_populates_endpoints_requests_points():
    conn = _conn()
    client = FakeClient(ITEMS)
    stats = await collect_sitemap(Config(), conn, client, hosts=["ex.com"])

    assert client.filters_seen["hosts"] == ["ex.com"]
    assert stats.endpoints_new == 2                 # GET /a and POST /login
    assert repo.count_endpoints(conn) == 2
    # one sitemap representative per endpoint (the two GET /a entries collapse)
    assert repo.count_requests(conn) == 2
    # x deduped across the two GET /a entries -> 3 points (x, user, pass)
    assert repo.count_insertion_points(conn) == 3
    assert stats.insertion_points_new == 3

    rows = conn.execute("SELECT burp_id, source, request_raw FROM requests ORDER BY id").fetchall()
    assert all(r["burp_id"] is None and r["source"] == "sitemap" for r in rows)
    assert all(r["request_raw"] for r in rows)
    # proxy incremental cursor untouched by site-map rows
    assert repo.max_burp_id(conn) is None


async def test_sitemap_rerun_is_idempotent():
    conn = _conn()
    client = FakeClient(ITEMS)
    await collect_sitemap(Config(), conn, client, hosts=["ex.com"])
    stats2 = await collect_sitemap(Config(), conn, client, hosts=["ex.com"])
    assert stats2.endpoints_new == 0
    assert stats2.requests_new == 0
    assert stats2.insertion_points_new == 0
    assert repo.count_requests(conn) == 2
    assert repo.count_insertion_points(conn) == 3


async def test_sitemap_limit_stops_early():
    conn = _conn()
    stats = await collect_sitemap(Config(), conn, FakeClient(ITEMS), hosts=["ex.com"], limit=1)
    assert stats.requests_seen == 1
    assert repo.count_requests(conn) == 1
