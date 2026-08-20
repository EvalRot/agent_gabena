"""Tests for the x8 discovery orchestrator using a fake runner (no x8 binary)."""

from __future__ import annotations

import asyncio

import pytest

from agent_gabena.config import Config
from agent_gabena.models import CandidateRequest, Endpoint, InsertionPoint, ParamSource, ParamType
from agent_gabena.storage import db as dbmod
from agent_gabena.storage import repository as repo
from agent_gabena.x8 import X8Result, discover


def _conn():
    conn = dbmod.connect(":memory:")
    dbmod.init_db(conn)
    return conn


def _seed(conn, n: int) -> list[int]:
    """Create n GET endpoints, each with one representative request."""
    ids = []
    for i in range(1, n + 1):
        eid, _ = repo.upsert_endpoint(
            conn, Endpoint(signature=f"GET ex.com/p{i}", method="GET", host="ex.com", path=f"/p{i}")
        )
        repo.upsert_request(
            conn,
            CandidateRequest(burp_id=i, method="GET", host="ex.com", url=f"http://ex.com/p{i}?a=1", path=f"/p{i}"),
            eid,
        )
        ids.append(eid)
    conn.commit()
    return ids


def _x8_point(name: str) -> InsertionPoint:
    return InsertionPoint(type=ParamType.QUERY, name=name, source=ParamSource.X8)


class FakeRunner:
    """Stand-in for X8Runner: sleeps per-target, records concurrency and kills."""

    def __init__(self, delays: dict[int, float], found: dict[int, list[InsertionPoint]]):
        self.delays = delays
        self.found = found
        self.started: list[int] = []
        self.killed: list[int] = []
        self._concurrent = 0
        self.max_concurrent = 0

    async def __call__(self, target) -> X8Result:
        self.started.append(target.endpoint_id)
        self._concurrent += 1
        self.max_concurrent = max(self.max_concurrent, self._concurrent)
        try:
            await asyncio.sleep(self.delays.get(target.endpoint_id, 0.0))
            return X8Result(target.endpoint_id, list(self.found.get(target.endpoint_id, [])))
        except asyncio.CancelledError:
            self.killed.append(target.endpoint_id)  # simulate subprocess kill
            raise
        finally:
            self._concurrent -= 1


async def test_discover_persists_all_and_tags_source():
    conn = _conn()
    ids = _seed(conn, 3)
    found = {eid: [_x8_point(f"h{eid}")] for eid in ids}
    fake = FakeRunner(delays={eid: 0.01 for eid in ids}, found=found)

    stats = await discover(Config(), conn, None, concurrency=3, run_target=fake)

    assert stats.done == 3
    assert stats.params_found == 3
    assert repo.endpoints_x8_by_status(conn).get("done") == 3
    assert repo.insertion_points_by_source(conn).get("x8") == 3


async def test_discover_respects_concurrency_limit():
    conn = _conn()
    ids = _seed(conn, 5)
    fake = FakeRunner(delays={eid: 0.05 for eid in ids}, found={eid: [] for eid in ids})

    await discover(Config(), conn, None, concurrency=2, run_target=fake)

    assert fake.max_concurrent <= 2
    assert repo.endpoints_x8_by_status(conn).get("done") == 5


async def test_discover_skips_already_scanned_unless_rescan():
    conn = _conn()
    ids = _seed(conn, 2)
    fake = FakeRunner(delays={eid: 0.0 for eid in ids}, found={eid: [] for eid in ids})
    await discover(Config(), conn, None, concurrency=2, run_target=fake)

    # Second run: nothing pending -> no targets.
    fake2 = FakeRunner(delays={}, found={})
    stats = await discover(Config(), conn, None, concurrency=2, run_target=fake2)
    assert stats.targets == 0
    assert fake2.started == []

    # With --rescan, endpoints are revisited.
    fake3 = FakeRunner(delays={eid: 0.0 for eid in ids}, found={eid: [] for eid in ids})
    stats3 = await discover(Config(), conn, None, concurrency=2, run_target=fake3, rescan=True)
    assert stats3.targets == 2


async def test_discover_records_errors():
    conn = _conn()
    ids = _seed(conn, 2)

    async def failing_runner(target):
        if target.endpoint_id == ids[0]:
            raise RuntimeError("boom")
        return X8Result(target.endpoint_id, [_x8_point("ok")])

    stats = await discover(Config(), conn, None, concurrency=2, run_target=failing_runner)
    assert stats.errors == 1
    assert stats.done == 1
    status = repo.endpoints_x8_by_status(conn)
    assert status.get("error") == 1
    assert status.get("done") == 1


async def test_discover_graceful_shutdown_keeps_completed_drops_inflight():
    conn = _conn()
    fast, slow1, slow2 = _seed(conn, 3)
    found = {fast: [_x8_point("fp")], slow1: [], slow2: []}
    delays = {fast: 0.01, slow1: 5.0, slow2: 5.0}
    fake = FakeRunner(delays=delays, found=found)

    task = asyncio.create_task(discover(Config(), conn, None, concurrency=3, run_target=fake))

    # Wait until the fast endpoint has been committed as done.
    for _ in range(300):
        await asyncio.sleep(0.01)
        if repo.endpoints_x8_by_status(conn).get("done", 0) >= 1:
            break

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    status = repo.endpoints_x8_by_status(conn)
    assert status.get("done") == 1          # the completed one is saved
    assert status.get("pending") == 2       # in-flight stay pending -> retryable
    assert set(fake.killed) == {slow1, slow2}   # in-flight subprocesses were killed
    assert repo.insertion_points_by_source(conn).get("x8") == 1
