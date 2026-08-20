"""Tests for the cheap gate: cheap signals OR SmartDiff divergence."""

from __future__ import annotations

from agent_gabena.scan.distill import ExchangePair
from agent_gabena.scan.gate import evaluate_gate
from agent_gabena.skills.base import GateSpec, Payload

_JSON = [("Content-Type", "application/json")]
P = Payload(id=1, value="'")


def _ex(body="", status=200, elapsed=100, headers=None):
    return ExchangePair(
        request_line="GET /a",
        status_code=status,
        response_headers=headers if headers is not None else _JSON,
        response_body=body,
        elapsed_ms=elapsed,
    )


# -- empty / cheap signals ----------------------------------------------------


def test_empty_gate_not_suspicious():
    r = evaluate_gate(GateSpec(), [_ex('{"a":1}')], [(P, _ex('{"a":1}'))])
    assert r.suspicious is False


def test_status_in_triggers():
    r = evaluate_gate(GateSpec(status_in=[500]), [_ex('{"a":1}')], [(P, _ex('{"a":1}', status=500))])
    assert r.suspicious and r.trigger_payload_ids == [1]


def test_status_change_triggers():
    r = evaluate_gate(GateSpec(status_change=True), [_ex("x", status=200)], [(P, _ex("x", status=500))])
    assert r.suspicious


def test_error_pattern_only_when_new():
    gate = GateSpec(error_patterns=["SQL syntax"])
    hit = evaluate_gate(gate, [_ex("welcome")], [(P, _ex("error in your SQL syntax near"))])
    assert hit.suspicious
    # already in baseline -> not a signal
    noop = evaluate_gate(gate, [_ex("SQL syntax always")], [(P, _ex("SQL syntax always"))])
    assert noop.suspicious is False


def test_time_threshold_triggers():
    gate = GateSpec(time_threshold_ms=4500)
    r = evaluate_gate(gate, [_ex("x")], [(P, _ex("x", elapsed=5200))])
    assert r.suspicious


# -- SmartDiff ----------------------------------------------------------------

_SD = GateSpec(content_threshold=0.98, structure_threshold=0.98)


def test_smartdiff_flags_real_divergence():
    baselines = [_ex('{"role":"user","ts":"1"}'),
                 _ex('{"role":"user","ts":"2"}'),
                 _ex('{"role":"user","ts":"3"}')]
    modified = _ex('{"role":"admin","ts":"9"}')  # role changed; ts is noise
    r = evaluate_gate(_SD, baselines, [(P, modified)])
    assert r.suspicious and 1 in r.trigger_payload_ids


def test_smartdiff_ignores_masked_noise():
    baselines = [_ex('{"role":"user","ts":"1"}'), _ex('{"role":"user","ts":"2"}')]
    modified = _ex('{"role":"user","ts":"999"}')  # only the noisy ts changed
    r = evaluate_gate(_SD, baselines, [(P, modified)])
    assert r.suspicious is False


def test_smartdiff_ignores_payload_echo():
    payload = Payload(id=1, value="XPAYLOADX")
    baselines = [_ex('{"q":"hi","role":"user"}'), _ex('{"q":"hi","role":"user"}')]
    modified = _ex('{"q":"XPAYLOADX","role":"user"}')  # only the echoed input changed
    r = evaluate_gate(_SD, baselines, [(payload, modified)])
    assert r.suspicious is False


def test_header_change_triggers():
    gate = GateSpec(header_change=True)
    base = _ex('{"a":1}', headers=[("Content-Type", "application/json")])
    mod = _ex('{"a":1}', headers=[("Content-Type", "application/json"), ("Set-Cookie", "s=1")])
    assert evaluate_gate(gate, [base], [(P, mod)]).suspicious


def test_status_and_body_are_independent():
    # body-only SmartDiff: identical body + different status is NOT flagged unless
    # a raw status check is enabled.
    baselines = [_ex('{"role":"user"}', status=200), _ex('{"role":"user"}', status=200)]
    modified = _ex('{"role":"user"}', status=500)  # body same, only status differs
    assert evaluate_gate(_SD, baselines, [(P, modified)]).suspicious is False
    assert evaluate_gate(GateSpec(status_change=True), baselines, [(P, modified)]).suspicious


def test_gate_reports_similarity_signals():
    baselines = [_ex('{"role":"user"}'), _ex('{"role":"user"}')]
    r = evaluate_gate(_SD, baselines, [(P, _ex('{"role":"admin"}'))])
    assert "content_sim" in r.signals["per_payload"][1]
