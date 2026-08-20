"""Tests for the SmartDiff response-comparison engine (parse / mask / compare)."""

from __future__ import annotations

from agent_gabena.scan.distill import ExchangePair
from agent_gabena.scan.smartdiff import (
    build_dynamic_mask,
    build_reflection_mask,
    build_substring_mask,
    compare,
    jaccard,
    parse,
)

_JSON = [("Content-Type", "application/json")]
_HTML = [("Content-Type", "text/html")]


def _ex(body="", status=200, headers=None):
    return ExchangePair(
        request_line="GET /a",
        status_code=status,
        response_headers=headers if headers is not None else _JSON,
        response_body=body,
        elapsed_ms=100,
    )


# -- jaccard ------------------------------------------------------------------


def test_jaccard_basics():
    assert jaccard(set(), set()) == 1.0
    assert jaccard({"a"}, set()) == 0.0
    assert jaccard({"a", "b"}, {"b", "c"}) == 1 / 3


# -- JSON parsing -------------------------------------------------------------


def test_parse_json_content_and_structure():
    p = parse(_ex('{"user":"bob","n":5,"ok":true,"child":{"x":"y"}}'))
    assert p.content["$.user"] == "bob"
    assert p.content["$.n"] == "5"
    assert p.content["$.ok"] == "true"
    assert p.content["$.child.x"] == "y"
    assert p.structure["$"] == "object"
    assert p.structure["$.child"] == "object"
    assert p.structure["$.n"] == "number"


def test_number_and_string_same_value_differ_in_structure():
    a = parse(_ex('{"v":1}'))
    b = parse(_ex('{"v":"1"}'))
    assert a.content["$.v"] == b.content["$.v"] == "1"
    assert a.structure["$.v"] == "number"
    assert b.structure["$.v"] == "string"


# -- dynamic mask -------------------------------------------------------------


def test_dynamic_mask_flags_changing_keys_only():
    bs = [parse(_ex('{"ts":"1","user":"bob"}')),
          parse(_ex('{"ts":"2","user":"bob"}')),
          parse(_ex('{"ts":"3","user":"bob"}'))]
    mask = build_dynamic_mask(bs)
    assert "$.ts" in mask.content
    assert "$.user" not in mask.content


def test_dynamic_mask_flags_intermittent_keys():
    bs = [parse(_ex('{"a":"1","b":"2"}')), parse(_ex('{"a":"1"}'))]  # b missing in 2nd
    assert "$.b" in build_dynamic_mask(bs).content


def test_dynamic_mask_empty_with_one_baseline():
    assert build_dynamic_mask([parse(_ex('{"a":"1"}'))]).content == set()


# -- reflection / substring masks --------------------------------------------


def test_reflection_mask_flags_marker_keys():
    probe = parse(_ex('{"echo":"zqx7","other":"x"}'))
    mask = build_reflection_mask(probe, "zqx7")
    assert "$.echo" in mask.content
    assert "$.other" not in mask.content


def test_substring_mask_flags_payload_keys():
    p = parse(_ex('{"q":"abcpayloadx","user":"bob"}'))
    mask = build_substring_mask(p, ["PAYLOADX"])  # case-insensitive
    assert "$.q" in mask.content
    assert "$.user" not in mask.content


# -- compare ------------------------------------------------------------------


def test_compare_identical_is_one():
    a = parse(_ex('{"user":"bob","role":"user"}'))
    r = compare(a, a)
    assert r.content_sim == 1.0 and r.structure_sim == 1.0


def test_compare_value_change_lowers_content_not_structure():
    a = parse(_ex('{"user":"bob","role":"user"}'))
    b = parse(_ex('{"user":"bob","role":"admin"}'))
    r = compare(a, b)
    assert r.content_sim < 1.0
    assert r.structure_sim == 1.0  # same shape, only a value changed


def test_masking_removes_noise_before_compare():
    b1 = parse(_ex('{"ts":"1","user":"bob"}'))
    b2 = parse(_ex('{"ts":"2","user":"bob"}'))
    mask = build_dynamic_mask([b1, b2])
    modified = parse(_ex('{"ts":"9","user":"bob"}'))  # only the noisy ts changed
    assert compare(mask.apply(b1), mask.apply(modified)).content_sim == 1.0


# -- text path ----------------------------------------------------------------


def test_text_shingles_give_graded_similarity():
    a = parse(_ex("the quick brown fox jumps over", headers=_HTML))
    b = parse(_ex("the quick brown cat jumps over", headers=_HTML))
    r = compare(a, b)
    assert 0.0 < r.content_sim < 1.0  # partial overlap, not all-or-nothing


def test_smartdiff_ignores_status_and_headers():
    # SmartDiff is body-only: status/headers are the gate's job, not here.
    a = parse(_ex("hello world foo bar", status=200, headers=_HTML))
    b = parse(_ex("hello world foo bar", status=500, headers=[("Content-Type", "text/html"), ("X-New", "1")]))
    r = compare(a, b)
    assert r.content_sim == 1.0 and r.structure_sim == 1.0  # identical body


# -- robustness ---------------------------------------------------------------


def test_invalid_json_falls_back_to_text_no_crash():
    p = parse(_ex("{not valid json", headers=_JSON))
    assert any(k.startswith("shingle:") for k in p.content)


def test_empty_body_no_crash():
    p = parse(_ex("", headers=_JSON))
    assert p.content == {}
    assert compare(p, p).content_sim == 1.0
