"""Collector: pull Burp proxy history through MCP and persist it.

Flow (all deterministic, no LLM):

1. Page through ``proxy_history_list`` with the configured filters. For each
   item, derive its endpoint signature (method+host+path), upsert the
   ``endpoints`` row, and upsert the raw ``requests`` row linked to it.
2. For every request whose insertion points are not yet extracted, call
   ``proxy_history_get_params`` (bounded concurrency) and upsert each point onto
   its **endpoint** — deduped, so a param seen on 500 history entries of the same
   endpoint is stored once.

Re-running is idempotent: requests are keyed by Burp ``id`` and extraction is
skipped for requests already processed.
"""

from __future__ import annotations

import asyncio
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Iterable, Protocol, Sequence

from ..models import CandidateRequest, Endpoint, InsertionPoint, ParamType
from ..storage import repository as repo


class SupportsHistory(Protocol):
    """Minimal client surface the collector needs (satisfied by AsyncMcpClient)."""

    def iter_proxy_history(self, page_size: int = ..., **filters: Any): ...

    async def proxy_history_get_params(self, id: int) -> dict[str, Any]: ...

    async def proxy_history_get(self, id: int, **opts: Any) -> dict[str, Any]: ...


@dataclass
class CollectStats:
    endpoints_new: int = 0
    requests_seen: int = 0
    requests_new: int = 0
    insertion_points_new: int = 0
    raw_stored: int = 0
    param_errors: int = 0
    errors: list[str] = field(default_factory=list)


def compute_signature(method: str, host: str, path: str | None) -> str:
    """Endpoint key: ``METHOD host/path`` with the query string stripped.

    Every proxy entry hitting the same method+host+path collapses to one
    endpoint, so its insertion points are stored once.
    """
    path_only = (path or "").split("?", 1)[0]
    return f"{method.upper()} {host}{path_only}"


def _candidate_from_list_item(item: dict[str, Any]) -> CandidateRequest:
    return CandidateRequest(
        burp_id=int(item["id"]),
        method=item.get("method", "GET"),
        scheme=item.get("protocol"),
        host=item.get("host", ""),
        port=item.get("port"),
        path=item.get("path"),
        url=item.get("url", ""),
        mime_type=item.get("mimeType"),
        status_code=item.get("statusCode"),
        in_scope=item.get("inScope"),
    )


def _insertion_points_from_result(result: dict[str, Any]) -> list[InsertionPoint]:
    points: list[InsertionPoint] = []
    for p in result.get("params", []) or []:
        try:
            ptype = ParamType(p["type"])
        except (KeyError, ValueError):
            continue
        points.append(
            InsertionPoint(
                type=ptype,
                name=p.get("name", ""),
                value=p.get("value"),
                json_path=p.get("jsonPath"),
                label=p.get("label"),
            )
        )
    return points


def _chunks(seq: Sequence[Any], size: int) -> Iterable[Sequence[Any]]:
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


def _build_filters(
    collect_cfg: Any,
    hosts: list[str] | None,
    in_scope: bool | None,
    since_id: int | None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {
        "in_scope_only": collect_cfg.in_scope_only if in_scope is None else in_scope,
        "exclude_static": collect_cfg.exclude_static,
    }
    if collect_cfg.has_response_only:
        filters["has_response"] = True
    if collect_cfg.methods:
        filters["methods"] = collect_cfg.methods
    effective_hosts = hosts if hosts else collect_cfg.hosts
    if effective_hosts:
        filters["hosts"] = effective_hosts
    if since_id is not None:
        # Incremental cursor: only history items with Burp id > since_id.
        filters["id_gt"] = since_id
    return filters


async def collect(
    config: Any,
    conn: sqlite3.Connection,
    client: SupportsHistory,
    *,
    hosts: list[str] | None = None,
    in_scope: bool | None = None,
    limit: int | None = None,
    since_id: int | None = None,
) -> CollectStats:
    """Run the collection pipeline against an already-open MCP *client*.

    The caller owns the client's lifecycle (``async with AsyncMcpClient(...)``)
    and the DB connection. Pass ``since_id`` to list only history items with a
    Burp id greater than it (incremental collection); ``None`` lists everything.

    Note: phase 2 (insertion-point extraction) always processes *every* request
    still marked unextracted, so leftovers from an interrupted prior run are
    completed even in incremental mode.
    """
    stats = CollectStats()
    filters = _build_filters(config.collect, hosts, in_scope, since_id)

    # 1) Ingest endpoints + request metadata from the paginated index.
    seen = 0
    async for item in client.iter_proxy_history(**filters):
        try:
            req = _candidate_from_list_item(item)
        except (KeyError, ValueError, TypeError) as exc:
            stats.errors.append(f"bad list item: {exc}")
            continue
        signature = compute_signature(req.method, req.host, req.path)
        endpoint = Endpoint(
            signature=signature, method=req.method, host=req.host, path=req.path
        )
        endpoint_id, ep_created = repo.upsert_endpoint(conn, endpoint)
        if ep_created:
            stats.endpoints_new += 1
        _, created = repo.upsert_request(conn, req, endpoint_id)
        stats.requests_seen += 1
        if created:
            stats.requests_new += 1
        seen += 1
        if limit is not None and seen >= limit:
            break
    conn.commit()

    # 2) Extract insertion points for unprocessed requests, deduped onto endpoints.
    pending = repo.requests_needing_params(conn)
    batch_size = max(1, getattr(config.mcp, "concurrency", 4) * 4)
    for chunk in _chunks(pending, batch_size):
        results = await asyncio.gather(
            *(client.proxy_history_get_params(int(r["burp_id"])) for r in chunk),
            return_exceptions=True,
        )
        for row, result in zip(chunk, results):
            if isinstance(result, Exception):
                stats.param_errors += 1
                stats.errors.append(f"get_params({row['burp_id']}): {result}")
                continue
            for ip in _insertion_points_from_result(result):
                _, created = repo.upsert_insertion_point(conn, int(row["endpoint_id"]), ip)
                if created:
                    stats.insertion_points_new += 1
            repo.mark_request_params_extracted(
                conn, int(row["id"]), result.get("contentType")
            )
        conn.commit()

    # 3) Store raw request bytes for each endpoint's representative request, so
    #    scans can replay it regardless of which Burp project is loaded later.
    missing_raw = repo.representative_requests_missing_raw(conn)
    for chunk in _chunks(missing_raw, batch_size):
        results = await asyncio.gather(
            *(
                client.proxy_history_get(int(r["burp_id"]), include=["request_raw"], decode="base64")
                for r in chunk
            ),
            return_exceptions=True,
        )
        for row, result in zip(chunk, results):
            if isinstance(result, Exception):
                stats.errors.append(f"get_raw({row['burp_id']}): {result}")
                continue
            raw = (result.get("request_raw") or {}).get("content")
            if raw:
                repo.set_request_raw(conn, int(row["request_id"]), raw)
                stats.raw_stored += 1
        conn.commit()

    return stats
