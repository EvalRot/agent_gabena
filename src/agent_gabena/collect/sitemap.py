"""Site Map collector: pull request/response entries for given hosts via MCP.

Unlike proxy-history collection, Site Map entries carry no Burp id, so the
``site_map_list`` tool returns each entry self-contained (metadata + raw request
bytes + parsed params) in one call. This collector therefore has no separate
param-extraction or raw-fetch phase: each entry is upserted directly.

Site-map requests are stored with ``source='sitemap'`` and a NULL ``burp_id``,
deduped as one representative request per endpoint. Endpoints and insertion
points are shared with proxy collection, so downstream ``discover``/``scan`` work
unchanged.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from ..models import CandidateRequest, Endpoint
from ..storage import repository as repo
from .collector import CollectStats, _insertion_points_from_result, compute_signature


def _candidate_from_sitemap_item(item: dict[str, Any]) -> CandidateRequest:
    return CandidateRequest(
        burp_id=None,
        method=item.get("method", "GET"),
        scheme=item.get("protocol"),
        host=item.get("host", ""),
        port=item.get("port"),
        path=item.get("path"),
        url=item.get("url", ""),
        mime_type=item.get("mimeType"),
        content_type=item.get("contentType"),
        status_code=item.get("statusCode"),
        in_scope=item.get("inScope"),
    )


async def collect_sitemap(
    config: Any,
    conn: sqlite3.Connection,
    client: Any,
    *,
    hosts: list[str],
    in_scope: bool | None = None,
    limit: int | None = None,
) -> CollectStats:
    """Collect Site Map entries for *hosts* into the endpoint-centric schema.

    *hosts* is required (non-empty); the server rejects an empty host filter.
    """
    stats = CollectStats()
    cc = config.collect
    filters: dict[str, Any] = {
        "hosts": hosts,
        "in_scope_only": cc.in_scope_only if in_scope is None else in_scope,
        "exclude_static": cc.exclude_static,
    }
    if cc.methods:
        filters["methods"] = cc.methods

    seen = 0
    async for item in client.iter_site_map(**filters):
        try:
            req = _candidate_from_sitemap_item(item)
        except (KeyError, ValueError, TypeError) as exc:
            stats.errors.append(f"bad site-map item: {exc}")
            continue

        signature = compute_signature(req.method, req.host, req.path)
        endpoint = Endpoint(signature=signature, method=req.method, host=req.host, path=req.path)
        endpoint_id, ep_created = repo.upsert_endpoint(conn, endpoint)
        if ep_created:
            stats.endpoints_new += 1

        request_raw = (item.get("request_raw") or {}).get("content")
        _, created = repo.upsert_sitemap_request(conn, req, endpoint_id, request_raw)
        stats.requests_seen += 1
        if created:
            stats.requests_new += 1
        if request_raw:
            stats.raw_stored += 1

        for ip in _insertion_points_from_result(item):
            _, ip_created = repo.upsert_insertion_point(conn, endpoint_id, ip)
            if ip_created:
                stats.insertion_points_new += 1

        seen += 1
        if limit is not None and seen >= limit:
            break

    conn.commit()
    return stats
