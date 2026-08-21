"""Tests for SkillExecutor: send plan, gating, verdict aggregation, caching, persistence."""

from __future__ import annotations

import logging

from agent_gabena.llm.oracle import Verdict
from agent_gabena.models import CandidateRequest, Endpoint, InsertionPoint, ParamType
from agent_gabena.scan import ScanTarget, SkillExecutor, run_scan, select_targets
from agent_gabena.skills import Skill
from agent_gabena.skills.base import Encoding, GateSpec, Payload, ScanConfig, VerdictSpec
from agent_gabena.storage import db as dbmod
from agent_gabena.storage import repository as repo

# Error-signature skill: 1 baseline, no SmartDiff (cheap gate only).
SKILL = Skill(
    vuln_class="sqli",
    title="SQLi",
    applicable_types=[ParamType.QUERY],
    payloads=[Payload(id=1, value="'"), Payload(id=2, value="1")],
    scan=ScanConfig(gate=GateSpec(error_patterns=["SQL syntax"])),
    verdict=VerdictSpec(criteria="DB error or boolean divergence."),
)

# SmartDiff skill: N baselines + probe + body comparison.
SKILL_SD = Skill(
    vuln_class="sqli",
    title="SQLi-SmartDiff",
    applicable_types=[ParamType.QUERY],
    payloads=[Payload(id=1, value="pp")],
    scan=ScanConfig(baseline_samples=2, gate=GateSpec(content_threshold=0.98)),
    verdict=VerdictSpec(criteria="boolean divergence."),
)


class FakeSendClient:
    """send_request stub: per-payload bodies; baseline = no payload. Records sends + opts."""

    def __init__(self, baseline_body: str, bodies: dict[str, str], content_type="application/json"):
        self.baseline_body = baseline_body
        self.bodies = bodies
        self.content_type = content_type
        self.sends: list[str | None] = []
        self.opts: list[dict] = []

    async def send_request(self, request, host, port, *, secure=True,
                           insertion_point=None, payload=None, strategy="append", **opts):
        self.sends.append(payload)
        self.opts.append(opts)
        body = self.baseline_body if payload is None else self.bodies.get(payload, self.baseline_body)
        return {
            "request_line": "GET /a",
            "status_code": 200,
            "response_headers": [{"name": "Content-Type", "value": self.content_type}],
            "response_body": {"encoding": "text", "content": body},
            "elapsed_ms": 100,
            "response_length": len(body),
        }


class FakeOracle:
    model = "fake-14b"

    def __init__(self, vulnerable=True, confidence=0.9):
        self.calls = 0
        self._v, self._c = vulnerable, confidence

    async def judge(self, request) -> Verdict:
        self.calls += 1
        return Verdict(vulnerable=self._v, confidence=self._c, evidence="ev", reasoning="rz")


def _target(ip_id=1, ep_id=1, vc="sqli"):
    return ScanTarget(
        insertion_point_id=ip_id, endpoint_id=ep_id, vuln_class=vc, type=ParamType.QUERY,
        name="id", json_path=None, sample_value="1", method="GET", burp_id=1,
        url="http://ex.com/a", request_raw="cmF3", host="ex.com", port=80, secure=False,
    )


# -- cheap-signal (error pattern) path ----------------------------------------


async def test_positive_when_error_signal_and_oracle_confirms():
    client = FakeSendClient("welcome", {"'": "You have an error in your SQL syntax near"})
    oracle = FakeOracle(vulnerable=True, confidence=0.9)
    ex = SkillExecutor(client, {"sqli": SKILL}, oracle)

    result = await ex.execute(_target())
    assert result.status == "done"
    assert result.verdict is not None and result.verdict.vulnerable
    assert result.payload == "'"
    assert result.model == "fake-14b"
    assert oracle.calls == 1          # only the suspicious payload reached the LLM
    assert client.sends == [None, "'", "1"]   # 1 baseline + 2 payloads (no probe: no SmartDiff)


async def test_clean_responses_never_call_oracle():
    client = FakeSendClient("welcome", {"'": "welcome", "1": "welcome"})
    oracle = FakeOracle()
    ex = SkillExecutor(client, {"sqli": SKILL}, oracle)

    result = await ex.execute(_target())
    assert result.status == "done"
    assert result.verdict is None
    assert oracle.calls == 0


async def test_no_llm_mode_uses_deterministic_verdict():
    client = FakeSendClient("welcome", {"'": "You have an error in your SQL syntax"})
    oracle = FakeOracle()
    ex = SkillExecutor(client, {"sqli": SKILL}, oracle, confirm_with_llm=False)

    result = await ex.execute(_target())
    assert result.verdict is not None and result.verdict.vulnerable
    assert oracle.calls == 0          # gated off


async def test_missing_request_raw_is_error():
    t = _target()
    t.request_raw = None
    ex = SkillExecutor(FakeSendClient("x", {}), {"sqli": SKILL}, FakeOracle())
    result = await ex.execute(t)
    assert result.status == "error"


# -- SmartDiff path -----------------------------------------------------------


async def test_smartdiff_flags_body_divergence():
    client = FakeSendClient('{"role":"user"}', {"pp": '{"role":"admin"}'})
    oracle = FakeOracle(vulnerable=True, confidence=0.9)
    ex = SkillExecutor(client, {"sqli": SKILL_SD}, oracle)

    result = await ex.execute(_target())
    assert result.verdict is not None and result.verdict.vulnerable
    assert oracle.calls == 1
    assert client.sends[:2] == [None, None]       # 2 baselines
    assert client.sends[2].startswith("evlrt")    # reflection probe marker
    assert client.sends[3] == "pp"                # payload


async def test_smartdiff_no_body_change_not_suspicious():
    client = FakeSendClient('{"role":"user"}', {"pp": '{"role":"user"}'})
    oracle = FakeOracle()
    ex = SkillExecutor(client, {"sqli": SKILL_SD}, oracle)

    result = await ex.execute(_target())
    assert result.verdict is None
    assert oracle.calls == 0


# -- time_delay path ----------------------------------------------------------


class FakeTimeClient:
    """send_request stub whose elapsed_ms depends on the payload (baseline is fast)."""

    def __init__(self, baseline_ms: int, payload_ms: dict[str, int]):
        self.baseline_ms = baseline_ms
        self.payload_ms = payload_ms
        self.sends: list[str | None] = []
        self.signals_seen: list[dict] = []

    async def send_request(self, request, host, port, *, secure=True,
                           insertion_point=None, payload=None, strategy="append", **opts):
        self.sends.append(payload)
        elapsed = self.baseline_ms if payload is None else self.payload_ms.get(payload, self.baseline_ms)
        return {
            "request_line": "GET /a",
            "status_code": 200,
            "response_headers": [{"name": "Content-Type", "value": "text/html"}],
            "response_body": {"encoding": "text", "content": "ok"},
            "elapsed_ms": elapsed,
            "response_length": 2,
        }


TIME_SKILL = Skill(
    vuln_class="sqli-time",
    title="SQLi time",
    applicable_types=[ParamType.QUERY],
    payloads=[Payload(id=1, value="' OR SLEEP(5)-- -", delay_ms=5000)],
    scan=ScanConfig(baseline_samples=1, gate=GateSpec(time_delay=True)),
    verdict=VerdictSpec(criteria="delay tracks the SLEEP payload."),
)


class RecordingOracle(FakeOracle):
    def __init__(self, **kw):
        super().__init__(**kw)
        self.signals: list[dict] = []

    async def judge(self, request) -> Verdict:
        self.signals.append(request.signals)
        return await super().judge(request)


async def test_time_delay_sends_baseline_and_feeds_timing_to_oracle():
    client = FakeTimeClient(baseline_ms=120, payload_ms={"' OR SLEEP(5)-- -": 5300})
    oracle = RecordingOracle(vulnerable=True, confidence=0.9)
    ex = SkillExecutor(client, {"sqli-time": TIME_SKILL}, oracle)

    result = await ex.execute(_target(vc="sqli-time"))
    assert result.status == "done"
    assert result.verdict is not None and result.verdict.vulnerable
    assert client.sends == [None, "' OR SLEEP(5)-- -"]     # 1 baseline + 1 payload
    assert oracle.calls == 1
    sig = oracle.signals[0]
    assert sig["elapsed_ms"] == 5300 and sig["elapsed_delta_ms"] == 5180


async def test_baseline_floor_sends_one_even_when_declared_zero():
    skill = Skill(
        vuln_class="sqli-time", title="t", applicable_types=[ParamType.QUERY],
        payloads=[Payload(id=1, value="' OR SLEEP(5)-- -", delay_ms=5000)],
        scan=ScanConfig(baseline_samples=0, gate=GateSpec(time_delay=True)),
        verdict=VerdictSpec(criteria="c"),
    )
    client = FakeTimeClient(baseline_ms=120, payload_ms={"' OR SLEEP(5)-- -": 5300})
    ex = SkillExecutor(client, {"sqli-time": skill}, FakeOracle())
    await ex.execute(_target(vc="sqli-time"))
    assert client.sends.count(None) == 1                   # floor of 1 baseline honored


# -- caching + passthrough ----------------------------------------------------


async def test_baselines_cached_per_endpoint():
    client = FakeSendClient('{"role":"user"}', {"pp": '{"role":"user"}'})
    ex = SkillExecutor(client, {"sqli": SKILL_SD}, FakeOracle())
    await ex.execute(_target(ip_id=1, ep_id=1))
    await ex.execute(_target(ip_id=2, ep_id=1))  # same endpoint, different point
    assert client.sends.count(None) == 2          # 2 baselines sent ONCE for the endpoint


async def test_encoding_and_json_type_passed_through():
    p = Payload(id=1, value="x", encoding=Encoding.URL, json_type="object")
    skill = Skill(vuln_class="sqli", title="t", applicable_types=[ParamType.QUERY],
                  payloads=[p], scan=ScanConfig(gate=GateSpec(status_in=[500])),
                  verdict=VerdictSpec(criteria="c"))
    client = FakeSendClient("base", {"x": "base"})
    ex = SkillExecutor(client, {"sqli": skill}, FakeOracle())
    await ex.execute(_target())
    assert any(o.get("encoding") == "url" and o.get("json_type") == "object" for o in client.opts)


# -- end to end ---------------------------------------------------------------


async def test_end_to_end_run_scan_writes_finding():
    conn = dbmod.connect(":memory:")
    dbmod.init_db(conn)
    eid, _ = repo.upsert_endpoint(conn, Endpoint(signature="GET ex.com/a", method="GET", host="ex.com", path="/a"))
    rid, _ = repo.upsert_request(conn, CandidateRequest(burp_id=1, method="GET", host="ex.com", url="http://ex.com/a?id=1", path="/a", scheme="http", port=80), eid)
    repo.set_request_raw(conn, rid, "cmF3")
    repo.upsert_insertion_point(conn, eid, InsertionPoint(type=ParamType.QUERY, name="id"))
    conn.commit()

    targets = select_targets(conn, SKILL)
    assert len(targets) == 1 and targets[0].request_raw == "cmF3"

    client = FakeSendClient("welcome", {"'": "You have an error in your SQL syntax"})
    ex = SkillExecutor(client, {"sqli": SKILL}, FakeOracle(vulnerable=True, confidence=0.95))
    stats = await run_scan(conn, targets, ex, concurrency=2)

    assert stats.done == 1
    assert stats.findings == 1
    assert repo.count_findings(conn) == 1
    assert repo.findings_by_class(conn) == {"sqli": 1}
    assert repo.scan_coverage_by_class(conn) == {"sqli": {"done": 1}}


# -- logging ------------------------------------------------------------------


async def test_gate_hit_and_verdict_are_logged(caplog):
    client = FakeSendClient("welcome", {"'": "You have an error in your SQL syntax"})
    ex = SkillExecutor(client, {"sqli": SKILL}, FakeOracle())
    with caplog.at_level(logging.INFO, logger="agent_gabena.scan.executor"):
        await ex.execute(_target())
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "gate HIT" in text
    assert "query:id" in text            # the suspicious insertion point
    assert "error pattern" in text       # why it tripped (cheap signal)
    assert "verdict payload#1" in text   # the verdict is logged too
