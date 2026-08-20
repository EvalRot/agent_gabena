"""Tests for direct scan: candidate selection + the execution harness."""

from __future__ import annotations

import asyncio

import pytest

from agent_gabena.models import CandidateRequest, Endpoint, InsertionPoint, ParamType
from agent_gabena.scan import ScanResult, ScanTarget, run_scan, select_targets
from agent_gabena.skills import Skill
from agent_gabena.skills.base import Payload, VerdictSpec
from agent_gabena.storage import db as dbmod
from agent_gabena.storage import repository as repo

_P = [Payload(id=1, value="'")]
SQLI_Q = Skill(vuln_class="sqli", title="t", applicable_types=[ParamType.QUERY],
               payloads=_P, verdict=VerdictSpec(criteria="c"))
SQLI_QC = Skill(vuln_class="sqli", title="t", applicable_types=[ParamType.QUERY, ParamType.COOKIE],
                payloads=_P, verdict=VerdictSpec(criteria="c"))


def _conn():
    conn = dbmod.connect(":memory:")
    dbmod.init_db(conn)
    return conn


def _seed_qc(conn):
    """One GET endpoint with a query point and a cookie point."""
    eid, _ = repo.upsert_endpoint(conn, Endpoint(signature="GET ex.com/a", method="GET", host="ex.com", path="/a"))
    repo.upsert_request(conn, CandidateRequest(burp_id=1, method="GET", host="ex.com", url="http://ex.com/a?x=1", path="/a"), eid)
    ipq, _ = repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.QUERY, name="x"))
    ipc, _ = repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.COOKIE, name="sid"))
    conn.commit()
    return eid, ipq, ipc


def _seed_points(conn, n):
    eid, _ = repo.upsert_endpoint(conn, Endpoint(signature="GET ex.com/a", method="GET", host="ex.com", path="/a"))
    repo.upsert_request(conn, CandidateRequest(burp_id=1, method="GET", host="ex.com", url="http://ex.com/a", path="/a"), eid)
    ids = []
    for i in range(n):
        ipid, _ = repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.QUERY, name=f"p{i}"))
        ids.append(ipid)
    conn.commit()
    return eid, ids


def _target(ip_id, endpoint_id, vc="sqli"):
    return ScanTarget(
        insertion_point_id=ip_id, endpoint_id=endpoint_id, vuln_class=vc,
        type=ParamType.QUERY, name="x", json_path=None, sample_value=None,
        method="GET", burp_id=1, url="http://ex.com/a",
        request_raw=None, host="ex.com", port=80, secure=False,
    )


# -- selection ----------------------------------------------------------------


def test_select_filters_by_applicable_type():
    conn = _conn()
    _, ipq, ipc = _seed_qc(conn)
    targets = select_targets(conn, SQLI_Q)  # applies to query only
    assert {t.insertion_point_id for t in targets} == {ipq}


def test_select_uncovered_then_skips_covered():
    conn = _conn()
    _, ipq, ipc = _seed_qc(conn)
    assert {t.insertion_point_id for t in select_targets(conn, SQLI_QC)} == {ipq, ipc}

    repo.record_scan_task(conn, ipq, "sqli", "done")
    conn.commit()
    assert {t.insertion_point_id for t in select_targets(conn, SQLI_QC)} == {ipc}

    # --rescan revisits covered points.
    assert {t.insertion_point_id for t in select_targets(conn, SQLI_QC, rescan=True)} == {ipq, ipc}


def test_select_retry_errors_includes_only_errored():
    conn = _conn()
    _, ipq, ipc = _seed_qc(conn)
    repo.record_scan_task(conn, ipq, "sqli", "done")
    repo.record_scan_task(conn, ipc, "sqli", "error")
    conn.commit()
    assert select_targets(conn, SQLI_QC) == []  # both have rows -> nothing new
    rt = select_targets(conn, SQLI_QC, retry_errors=True)
    assert {t.insertion_point_id for t in rt} == {ipc}


def test_select_limit_and_host():
    conn = _conn()
    _seed_qc(conn)
    assert len(select_targets(conn, SQLI_QC, limit=1)) == 1
    assert select_targets(conn, SQLI_QC, hosts=["other.com"]) == []


# -- execution harness --------------------------------------------------------


class FakeExecutor:
    def __init__(self, delays, statuses=None):
        self.delays = delays
        self.statuses = statuses or {}
        self.started: list[int] = []
        self.killed: list[int] = []
        self._c = 0
        self.max_concurrent = 0

    async def __call__(self, target):
        self.started.append(target.insertion_point_id)
        self._c += 1
        self.max_concurrent = max(self.max_concurrent, self._c)
        try:
            await asyncio.sleep(self.delays.get(target.insertion_point_id, 0.0))
            status = self.statuses.get(target.insertion_point_id, "done")
            if status == "raise":
                raise RuntimeError("boom")
            return ScanResult(target.insertion_point_id, target.vuln_class, status)
        except asyncio.CancelledError:
            self.killed.append(target.insertion_point_id)
            raise
        finally:
            self._c -= 1


async def test_run_scan_records_done():
    conn = _conn()
    eid, ids = _seed_points(conn, 3)
    fake = FakeExecutor(delays={i: 0.01 for i in ids})
    stats = await run_scan(conn, [_target(i, eid) for i in ids], fake, concurrency=3)
    assert stats.done == 3 and stats.errors == 0
    assert repo.scan_coverage_by_class(conn) == {"sqli": {"done": 3}}


async def test_run_scan_records_errors():
    conn = _conn()
    eid, ids = _seed_points(conn, 2)
    fake = FakeExecutor(delays={i: 0.0 for i in ids}, statuses={ids[0]: "raise"})
    stats = await run_scan(conn, [_target(i, eid) for i in ids], fake, concurrency=2)
    assert stats.done == 1 and stats.errors == 1
    cov = repo.scan_coverage_by_class(conn)["sqli"]
    assert cov.get("done") == 1 and cov.get("error") == 1


async def test_run_scan_respects_concurrency():
    conn = _conn()
    eid, ids = _seed_points(conn, 5)
    fake = FakeExecutor(delays={i: 0.05 for i in ids})
    await run_scan(conn, [_target(i, eid) for i in ids], fake, concurrency=2)
    assert fake.max_concurrent <= 2


async def test_run_scan_graceful_shutdown_keeps_completed():
    conn = _conn()
    eid, ids = _seed_points(conn, 3)
    fast, slow1, slow2 = ids
    fake = FakeExecutor(delays={fast: 0.01, slow1: 5.0, slow2: 5.0})
    task = asyncio.create_task(run_scan(conn, [_target(i, eid) for i in ids], fake, concurrency=3))

    for _ in range(300):
        await asyncio.sleep(0.01)
        if repo.scan_coverage_by_class(conn).get("sqli", {}).get("done", 0) >= 1:
            break

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    cov = repo.scan_coverage_by_class(conn).get("sqli", {})
    assert cov.get("done") == 1              # completed unit saved
    assert "error" not in cov               # in-flight units left NO row -> retryable
    assert set(fake.killed) == {slow1, slow2}
