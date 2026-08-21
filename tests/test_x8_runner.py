"""Tests for the x8 output parser (no x8 binary required)."""

from __future__ import annotations

import base64

from agent_gabena.models import ParamSource, ParamType
from agent_gabena.x8.runner import _parse_raw_request, parse_x8_output


def test_parse_found_params():
    text = (
        '[{"method":"GET","url":"http://x/","status":200,"size":10,'
        '"found_params":[{"name":"debug","value":""},{"name":"redirect","value":"z"}]}]'
    )
    points = parse_x8_output(text, ParamType.QUERY)
    assert {p.name for p in points} == {"debug", "redirect"}
    assert all(p.source is ParamSource.X8 for p in points)
    assert all(p.type is ParamType.QUERY for p in points)
    assert all(p.label and p.label.startswith("x8 ") for p in points)


def test_parse_empty_and_no_params():
    assert parse_x8_output("", ParamType.QUERY) == []
    assert parse_x8_output("   ", ParamType.QUERY) == []
    assert parse_x8_output('[{"found_params":[]}]', ParamType.QUERY) == []


def test_parse_dedups_names_and_uses_body_type():
    text = '[{"found_params":[{"name":"a"},{"name":"a"},{"name":"b"}]}]'
    points = parse_x8_output(text, ParamType.BODY)
    assert [p.name for p in points] == ["a", "b"]
    assert all(p.type is ParamType.BODY for p in points)


def test_parse_lenient_with_progress_noise():
    # x8 may print progress lines before the JSON result.
    text = "querying...\n[####] done\n[{\"found_params\":[{\"name\":\"q\"}]}]"
    points = parse_x8_output(text, ParamType.QUERY)
    assert [p.name for p in points] == ["q"]


def test_parse_object_form_and_bare_names():
    # Tolerate a top-level object and bare-string param entries.
    text = '{"found_params":["token","next"]}'
    points = parse_x8_output(text, ParamType.QUERY)
    assert {p.name for p in points} == {"token", "next"}


# -- raw request parsing (feeds x8 headers/body without an MCP round-trip) ----


def _b64(raw: str) -> str:
    return base64.b64encode(raw.encode()).decode()


def test_parse_raw_request_splits_headers_and_body():
    raw = _b64("POST /a HTTP/1.1\r\nHost: ex.com\r\nCookie: s=1\r\nContent-Length: 5\r\n\r\nhello")
    parsed = _parse_raw_request(raw)
    names = {h["name"]: h["value"] for h in parsed["request_headers"]}
    assert names == {"Host": "ex.com", "Cookie": "s=1", "Content-Length": "5"}
    assert parsed["request_body"]["content"] == "hello"


def test_parse_raw_request_no_body():
    raw = _b64("GET /a?x=1 HTTP/1.1\r\nHost: ex.com\r\n\r\n")
    parsed = _parse_raw_request(raw)
    assert parsed["request_body"]["content"] == ""
    assert {h["name"] for h in parsed["request_headers"]} == {"Host"}
