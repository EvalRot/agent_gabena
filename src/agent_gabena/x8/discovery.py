"""x8 discovery orchestrator: parallel runs, incremental persistence, clean stop.

Design goals (mirroring the collector, but with subprocesses):

* **Parallel** — a bounded pool of concurrent x8 runs (``asyncio.Semaphore``).
* **Incremental persistence** — each endpoint's result is committed the moment
  its x8 run finishes, so nothing already done is lost.
* **Graceful shutdown** — on Ctrl+C the in-flight x8 processes are killed (in the
  runner's cancel handler) and NOT marked done, so they stay ``pending`` and are
  retried next run; every endpoint that already finished keeps its data.

Because a completed run is committed before the next is awaited, a cancellation
can only drop work that had not finished — which is exactly the requirement.
"""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from ..models import ParamType
from ..storage import repository as repo
from .runner import X8Result, X8Runner, X8Target

# A runner is any awaitable-callable turning a target into a result (real or fake).
Runner = Callable[[X8Target], Awaitable[X8Result]]


@dataclass
class DiscoveryStats:
    targets: int = 0
    done: int = 0
    errors: int = 0
    params_found: int = 0
    error_messages: list[str] = field(default_factory=list)


def _select_targets(
    conn: sqlite3.Connection,
    *,
    hosts: list[str] | None,
    limit: int | None,
    rescan: bool,
) -> list[X8Target]:
    rows = repo.endpoints_for_x8(conn, hosts=hosts, limit=limit, rescan=rescan)
    targets: list[X8Target] = []
    for r in rows:
        method = (r["method"] or "GET").upper()
        # GET-like methods fuzz the query string; others fuzz the body.
        ptype = ParamType.QUERY if method in ("GET", "HEAD", "DELETE", "OPTIONS") else ParamType.BODY
        targets.append(
            X8Target(
                endpoint_id=int(r["endpoint_id"]),
                burp_id=int(r["burp_id"]) if r["burp_id"] is not None else None,
                method=method,
                url=r["url"],
                param_type=ptype,
                request_raw=r["request_raw"],
            )
        )
    return targets


def _persist(
    conn: sqlite3.Connection, result: X8Result, stats: DiscoveryStats, seen: set[int]
) -> None:
    """Commit one completed x8 result. Idempotent per endpoint (via *seen*)."""
    if result.endpoint_id in seen:
        return
    seen.add(result.endpoint_id)

    if result.error:
        repo.mark_endpoint_x8(conn, result.endpoint_id, "error", found=0)
        stats.errors += 1
        stats.error_messages.append(f"endpoint {result.endpoint_id}: {result.error}")
    else:
        new = 0
        for ip in result.found:
            _, created = repo.upsert_insertion_point(conn, result.endpoint_id, ip)
            if created:
                new += 1
        repo.mark_endpoint_x8(conn, result.endpoint_id, "done", found=new)
        stats.done += 1
        stats.params_found += new
    conn.commit()


async def discover(
    config: Any,
    conn: sqlite3.Connection,
    client: Any,
    *,
    hosts: list[str] | None = None,
    limit: int | None = None,
    concurrency: int | None = None,
    rescan: bool = False,
    run_target: Runner | None = None,
) -> DiscoveryStats:
    """Run x8 across pending endpoints. ``run_target`` overrides the real runner (tests)."""
    stats = DiscoveryStats()
    targets = _select_targets(conn, hosts=hosts, limit=limit, rescan=rescan)
    stats.targets = len(targets)
    if not targets:
        return stats

    conc = concurrency or config.x8.concurrency
    sem = asyncio.Semaphore(max(1, conc))
    runner: Runner = run_target if run_target is not None else X8Runner(config, client)
    seen: set[int] = set()

    async def worker(target: X8Target) -> X8Result:
        async with sem:
            try:
                return await runner(target)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # one endpoint's failure must not kill the run
                return X8Result(target.endpoint_id, error=f"{type(exc).__name__}: {exc}")

    tasks = [asyncio.create_task(worker(t)) for t in targets]
    try:
        for fut in asyncio.as_completed(tasks):
            _persist(conn, await fut, stats, seen)
    except asyncio.CancelledError:
        # Save any result that finished but had not been consumed yet, then cancel
        # the rest. In-flight runners kill their x8 subprocess in their own cancel
        # handler; unfinished endpoints are left 'pending' for the next run.
        for t in tasks:
            if t.done() and not t.cancelled() and t.exception() is None:
                _persist(conn, t.result(), stats, seen)
            else:
                t.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.gather(*tasks, return_exceptions=True)
        raise

    return stats
