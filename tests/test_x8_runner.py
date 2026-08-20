"""Tests for the x8 output parser (no x8 binary required)."""

from __future__ import annotations

from agent_gabena.models import ParamSource, ParamType
from agent_gabena.x8.runner import parse_x8_output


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
