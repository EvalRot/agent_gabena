"""Direct scan (phase 2): select candidates on the fly, execute, record coverage.

No separate planner and no pre-seeded queue: candidates are derived directly from
the DB each run (``insertion_points`` applicable to the skill with no completed
``scan_task`` for the class). ``scan_tasks`` is written lazily on completion, so:

* re-running resumes naturally (the same selection query skips done rows);
* an interrupted in-flight unit leaves no row and is simply re-selected next run.

The execution harness mirrors ``x8`` discovery: bounded-parallel workers, each
result committed the moment it finishes, and a graceful Ctrl+C that keeps
completed units and drops in-flight ones.

The per-unit *executor* (send baselines/probe/payloads via Burp -> gate -> LLM
verdict) lives in ``executor.py``; ``run_scan`` here just schedules it with
bounded parallelism and persists each result the moment it completes.
"""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from ..llm.oracle import Verdict
from ..models import ParamType
from ..storage import repository as repo

UNAVAILABLE_REASON = (
    "the EvlrtScan MCP server does not expose the `send_request` tool required to "
    "send modified requests"
)


@dataclass
class ScanTarget:
    """One unit of scan work: an insertion point to test for a vuln class."""

    insertion_point_id: int
    endpoint_id: int
    vuln_class: str
    type: ParamType
    name: str
    json_path: str | None
    sample_value: str | None
    method: str
    burp_id: int | None   # representative request (reference only; None for site-map rows)
    url: str
    # Project-independent replay: the request is sent from these stored bytes, not a Burp id.
    request_raw: str | None
    host: str
    port: int | None
    secure: bool


@dataclass
class ScanResult:
    """Outcome of one scan unit."""

    insertion_point_id: int
    vuln_class: str
    status: str                       # 'done' | 'error'
    error: str | None = None
    verdict: Verdict | None = None    # set when the oracle judged (positive → finding)
    payload: str | None = None        # the payload that triggered a positive verdict
    model: str | None = None


@dataclass
class ScanStats:
    targets: int = 0
    done: int = 0
    errors: int = 0
    findings: int = 0
    error_messages: list[str] = field(default_factory=list)


# An executor turns a target into a result (real impl or a test fake).
Executor = Callable[[ScanTarget], Awaitable[ScanResult]]


def select_targets(
    conn: sqlite3.Connection,
    skill,
    *,
    hosts: list[str] | None = None,
    limit: int | None = None,
    rescan: bool = False,
    retry_errors: bool = False,
) -> list[ScanTarget]:
    """Select insertion points to scan for *skill* (direct, on-the-fly)."""
    rows = repo.select_scan_candidates(
        conn,
        skill.vuln_class,
        [t.value for t in skill.applicable_types],
        hosts=hosts,
        limit=limit,
        rescan=rescan,
        retry_errors=retry_errors,
    )
    return [
        ScanTarget(
            insertion_point_id=int(r["insertion_point_id"]),
            endpoint_id=int(r["endpoint_id"]),
            vuln_class=skill.vuln_class,
            type=ParamType(r["type"]),
            name=r["name"],
            json_path=r["json_path"] or None,
            sample_value=r["sample_value"],
            method=r["method"],
            burp_id=int(r["burp_id"]) if r["burp_id"] is not None else None,
            url=r["url"],
            request_raw=r["request_raw"],
            host=r["host"],
            port=int(r["port"]) if r["port"] is not None else None,
            secure=(r["scheme"] or "https").lower() == "https",
        )
        for r in rows
    ]


def _persist(
    conn: sqlite3.Connection, result: ScanResult, stats: ScanStats, seen: set[tuple[int, str]]
) -> None:
    key = (result.insertion_point_id, result.vuln_class)
    if key in seen:
        return
    seen.add(key)
    task_id = repo.record_scan_task(
        conn, result.insertion_point_id, result.vuln_class, result.status, error=result.error
    )
    if result.status == "error":
        stats.errors += 1
        if result.error:
            stats.error_messages.append(result.error)
    else:
        stats.done += 1
        if result.verdict is not None and result.verdict.vulnerable:
            repo.record_finding(
                conn, task_id, result.vuln_class,
                vulnerable=True,
                confidence=result.verdict.confidence,
                payload=result.payload,
                evidence=result.verdict.evidence,
                reasoning=result.verdict.reasoning,
                model=result.model,
            )
            stats.findings += 1
    conn.commit()


async def run_scan(
    conn: sqlite3.Connection,
    targets: list[ScanTarget],
    executor: Executor,
    *,
    concurrency: int,
) -> ScanStats:
    """Execute scan *targets* with bounded parallelism and a clean Ctrl+C.

    Each finished unit is committed immediately; on cancellation, completed units
    are saved and in-flight ones are dropped (left un-recorded -> retried later).
    """
    stats = ScanStats(targets=len(targets))
    if not targets:
        return stats

    sem = asyncio.Semaphore(max(1, concurrency))
    seen: set[tuple[int, str]] = set()

    async def worker(target: ScanTarget) -> ScanResult:
        async with sem:
            try:
                return await executor(target)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # one unit's failure must not kill the run
                return ScanResult(
                    target.insertion_point_id, target.vuln_class, "error",
                    error=f"{type(exc).__name__}: {exc}",
                )

    tasks = [asyncio.create_task(worker(t)) for t in targets]
    try:
        for fut in asyncio.as_completed(tasks):
            _persist(conn, await fut, stats, seen)
    except asyncio.CancelledError:
        for t in tasks:
            if t.done() and not t.cancelled() and t.exception() is None:
                _persist(conn, t.result(), stats, seen)
            else:
                t.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.gather(*tasks, return_exceptions=True)
        raise

    return stats
