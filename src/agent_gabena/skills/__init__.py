"""Skills: declarative per-vuln-subclass definitions.

Each vulnerability subclass is described by one YAML file (see ``examples/``). A
skill carries everything the deterministic scanner and the LLM oracle need, as
data: which insertion points to target (``applicable_types``), which payloads to
inject (``payloads``), how many baselines to send and the cheap deterministic
gate (``scan``), and the criteria the oracle judges against (``verdict``). Adding
a new subclass is a new file — no Python changes and no scan-strategy selector.
"""

from .base import (
    Encoding,
    GateSpec,
    InjectionStrategy,
    Payload,
    ScanConfig,
    Severity,
    Skill,
    VerdictSpec,
)
from .loader import default_skills_dir, load_skill, load_skills_dir

__all__ = [
    "Encoding",
    "GateSpec",
    "InjectionStrategy",
    "Payload",
    "ScanConfig",
    "Severity",
    "Skill",
    "VerdictSpec",
    "default_skills_dir",
    "load_skill",
    "load_skills_dir",
]
