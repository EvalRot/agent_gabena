"""Load and validate declarative skill YAML files."""

from __future__ import annotations

import warnings
from pathlib import Path

import yaml

from .base import Skill


def default_skills_dir() -> Path:
    """Directory of bundled example skills, used when none is configured."""
    return Path(__file__).parent / "examples"


def load_skill(path: str | Path) -> Skill:
    """Parse and validate a single skill YAML file.

    Raises ``pydantic.ValidationError`` on a malformed/incomplete skill and
    ``yaml.YAMLError`` on invalid YAML. Emits a warning (does not fail) when the
    gate has no conditions — such a skill sends every exchange to the LLM, which
    defeats the cheap pre-filter.
    """
    raw = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Skill file {path} must contain a YAML mapping at the top level")
    skill = Skill.model_validate(data)
    if skill.scan.gate.is_empty():
        warnings.warn(
            f"skill {skill.vuln_class!r} ({path}): scan.gate has no conditions — "
            "every exchange will be sent to the LLM (no cheap pre-filter)",
            stacklevel=2,
        )
    return skill


def load_skills_dir(directory: str | Path) -> dict[str, Skill]:
    """Load every ``*.yaml``/``*.yml`` skill in *directory*, keyed by ``vuln_class``.

    Warns (does not fail) when two files declare the same ``vuln_class``; the
    later one (in sorted order) wins.
    """
    directory = Path(directory)
    paths = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
    skills: dict[str, Skill] = {}
    for p in paths:
        skill = load_skill(p)
        if skill.vuln_class in skills:
            warnings.warn(
                f"duplicate vuln_class {skill.vuln_class!r} in {p} — "
                "overrides the earlier skill with the same class",
                stacklevel=2,
            )
        skills[skill.vuln_class] = skill
    return skills
