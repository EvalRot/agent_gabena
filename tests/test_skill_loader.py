"""Tests for declarative skill loading/validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

import agent_gabena.skills as skills_pkg
from agent_gabena.models import ParamType
from agent_gabena.skills import (
    GateSpec,
    Payload,
    ScanConfig,
    Skill,
    VerdictSpec,
    load_skill,
    load_skills_dir,
)

EXAMPLES = Path(skills_pkg.__file__).parent / "examples"

_VERDICT = VerdictSpec(criteria="c")


def _skill(**kw):
    """Build a valid skill, overriding fields for validation tests."""
    base = dict(
        vuln_class="x",
        title="X",
        applicable_types=[ParamType.QUERY],
        payloads=[Payload(id=1, value="'")],
        verdict=_VERDICT,
    )
    base.update(kw)
    return Skill(**base)


# -- loading the bundled example ---------------------------------------------


def test_load_example_sqli_skill():
    skill = load_skill(EXAMPLES / "sqli.yaml")
    assert skill.vuln_class == "sqli"
    assert skill.applies_to(ParamType.QUERY)
    assert len(skill.payloads) >= 3
    assert skill.verdict.criteria
    assert "SQL syntax" in skill.scan.gate.error_patterns


def test_load_skills_dir_keys_by_vuln_class():
    skills = load_skills_dir(EXAMPLES)
    assert "sqli" in skills
    assert skills["sqli"].title == "SQL Injection"


def test_load_skills_dir_reads_yml_extension(tmp_path):
    (tmp_path / "s.yml").write_text(
        "vuln_class: y\ntitle: Y\napplicable_types: [query]\n"
        "payloads:\n  - {id: 1, value: x}\n"
        "scan:\n  gate: {status_change: true}\n"
        "verdict:\n  criteria: c\n",
        encoding="utf-8",
    )
    skills = load_skills_dir(tmp_path)
    assert set(skills) == {"y"}


# -- YAML-level validation ----------------------------------------------------


def test_invalid_skill_missing_verdict_raises(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "vuln_class: x\ntitle: X\napplicable_types: [query]\n"
        "payloads:\n  - {id: 1, value: x}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_skill(bad)


def test_invalid_skill_bad_param_type_raises(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "vuln_class: x\ntitle: X\napplicable_types: [nonsense]\n"
        "payloads:\n  - {id: 1, value: x}\n"
        "verdict:\n  criteria: c\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_skill(bad)


# -- schema validation (pydantic model) --------------------------------------


def test_empty_payloads_raises():
    with pytest.raises(ValidationError):
        _skill(payloads=[])


def test_empty_applicable_types_raises():
    with pytest.raises(ValidationError):
        _skill(applicable_types=[])


def test_duplicate_payload_ids_raise():
    with pytest.raises(ValidationError):
        _skill(payloads=[Payload(id=1, value="a"), Payload(id=1, value="b")])


def test_bad_error_pattern_regex_raises():
    with pytest.raises(ValidationError):
        _skill(scan=ScanConfig(gate=GateSpec(error_patterns=["("])))


def test_negative_baseline_samples_raises():
    with pytest.raises(ValidationError):
        _skill(scan=ScanConfig(baseline_samples=-1))


def test_bad_json_type_raises():
    with pytest.raises(ValidationError):
        _skill(payloads=[Payload(id=1, value="x", json_type="bogus")])


def test_smartdiff_needs_two_baselines_raises():
    # content/structure thresholds (SmartDiff) need >= 2 baselines to learn noise.
    with pytest.raises(ValidationError):
        _skill(scan=ScanConfig(baseline_samples=1, gate=GateSpec(content_threshold=0.95)))


def test_smartdiff_ok_with_two_baselines():
    s = _skill(scan=ScanConfig(baseline_samples=2, gate=GateSpec(structure_threshold=0.9)))
    assert s.scan.gate.smartdiff_enabled
    assert s.scan.gate.structure_threshold == 0.9


def test_threshold_out_of_range_raises():
    with pytest.raises(ValidationError):
        _skill(scan=ScanConfig(baseline_samples=2, gate=GateSpec(content_threshold=1.5)))


def test_verdict_prompt_missing_placeholder_raises():
    with pytest.raises(ValidationError):
        _skill(verdict=VerdictSpec(criteria="c", prompt="only {{modified}} here"))
