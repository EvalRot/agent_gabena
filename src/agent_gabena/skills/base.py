"""Schema for a declarative skill (one vulnerability subclass).

A skill fully describes how to probe one insertion point for one vulnerability
subclass, entirely as data:

* ``payloads`` — the modified requests to send (each with its own injection
  strategy and encoding);
* ``scan.baseline_samples`` — how many unmodified (baseline) requests to send;
* ``scan.gate`` — the cheap, deterministic gate that decides whether an exchange
  is worth an (expensive) LLM verdict;
* ``verdict`` — the instruction/criteria handed to the LLM oracle.

There is **no** scan-strategy selector: the algorithm is implied by the data
(baseline count + payload count + which gate conditions are set), so the executor
runs one generic loop for every skill. Subclasses that need different request
plans or detection logic are simply *separate skills* (e.g. ``sqli-blind-time``
vs. ``sqli-blind-boolean``), each with its own ``vuln_class``.
"""

from __future__ import annotations

import re
from enum import Enum

from pydantic import BaseModel, Field, model_validator

from ..models import ParamType


class InjectionStrategy(str, Enum):
    """How a payload is combined with the original value (maps to send_request)."""

    APPEND = "append"
    REPLACE = "replace"
    INSERT = "insert"
    WRAP = "wrap"


class Encoding(str, Enum):
    """Output encoding for the injected value (maps to send_request's ``encoding``)."""

    AUTO = "auto"
    PLAIN = "plain"
    URL = "url"
    BASE64 = "base64"
    BASE64URL = "base64url"
    UNICODE = "unicode"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_JSON_TYPES = {"keep", "object", "array"}


class Payload(BaseModel):
    """A single payload to inject — i.e. one modified request."""

    id: int                                       # unique numeric label (for the LLM and evidence)
    value: str
    strategy: InjectionStrategy = InjectionStrategy.APPEND  # injection; maps to send_request `strategy`
    encoding: Encoding = Encoding.AUTO
    json_type: str | None = None                  # keep|object|array (JSON insertion points)
    delay_ms: int | None = None                   # expected injected delay (ms) for the time_delay gate

    @model_validator(mode="after")
    def _check_json_type(self) -> "Payload":
        if self.json_type is not None and self.json_type not in _JSON_TYPES:
            raise ValueError(
                f"payload {self.id}: json_type must be one of {sorted(_JSON_TYPES)}"
            )
        if self.delay_ms is not None and self.delay_ms < 0:
            raise ValueError(f"payload {self.id}: delay_ms must be >= 0")
        return self


class GateSpec(BaseModel):
    """Cheap, deterministic gate: does an exchange deserve an (expensive) LLM verdict?

    Only the conditions that are set are evaluated, and the gate fires if **any**
    of them holds (OR). Expensive signals (SmartDiff content/structure
    similarity) are computed only when a threshold is configured, so obvious
    non-events never cost a verdict.
    """

    status_change: bool = False                   # modified status != baseline status
    status_in: list[int] = Field(default_factory=list)   # modified status in this set
    header_change: bool = False                    # a response header name added/removed vs baseline
    error_patterns: list[str] = Field(default_factory=list)  # regex present in modified, absent in baseline
    reflect: bool = False                          # payload value reflected in modified body
    time_delay: bool = False                        # modified elapsed_ms >= the payload's own delay_ms
    time_threshold_ms: float | None = None         # any modified with elapsed_ms >= this (absolute)
    content_threshold: float | None = None         # SmartDiff: content_sim >= this counts as "similar"
    structure_threshold: float | None = None       # SmartDiff: structure_sim >= this counts as "similar"

    @model_validator(mode="after")
    def _check(self) -> "GateSpec":
        for pat in self.error_patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"invalid error_pattern regex {pat!r}: {exc}") from exc
        for name, val in (("content_threshold", self.content_threshold),
                          ("structure_threshold", self.structure_threshold)):
            if val is not None and not (0.0 <= val <= 1.0):
                raise ValueError(f"{name} must be within [0.0, 1.0]")
        return self

    @property
    def smartdiff_enabled(self) -> bool:
        """True when SmartDiff (content/structure similarity) is configured."""
        return self.content_threshold is not None or self.structure_threshold is not None

    def is_empty(self) -> bool:
        """True when no condition is configured (the gate would pass everything)."""
        return not (
            self.status_change
            or self.status_in
            or self.header_change
            or self.error_patterns
            or self.reflect
            or self.time_delay
            or self.time_threshold_ms is not None
            or self.smartdiff_enabled
        )


class VerdictSpec(BaseModel):
    """Instruction handed to the LLM oracle when judging a gated exchange.

    ``system``/``prompt`` are full, skill-authored prompt templates (the skill owns
    the whole prompt). Both default to the built-in templates when unset. Templates
    use ``{{...}}`` placeholders resolved by the prompt builder: ``{{baseline}}``,
    ``{{modified}}``, ``{{payload}}``, ``{{criteria}}``, ``{{false_positive_notes}}``,
    ``{{param}}``, ``{{vuln_class}}``, ``{{signals}}``.
    """

    criteria: str
    false_positive_notes: str | None = None
    system: str | None = None
    prompt: str | None = None

    @model_validator(mode="after")
    def _check(self) -> "VerdictSpec":
        if self.prompt is not None:
            for token in ("{{baseline}}", "{{modified}}"):
                if token not in self.prompt:
                    raise ValueError(f"verdict.prompt must contain {token}")
        return self


class ScanConfig(BaseModel):
    """How to scan: how many baselines to send + the cheap gate."""

    baseline_samples: int = 1                     # unmodified requests to send (0 = none)
    confirm_with_llm: bool | None = None          # None = inherit config.scan.confirm_with_llm
    gate: GateSpec = Field(default_factory=GateSpec)

    @model_validator(mode="after")
    def _check(self) -> "ScanConfig":
        if self.baseline_samples < 0:
            raise ValueError("baseline_samples must be >= 0")
        return self


class Skill(BaseModel):
    """A complete vulnerability-subclass definition (fully declarative)."""

    vuln_class: str
    title: str
    description: str = ""
    severity: Severity = Severity.INFO
    applicable_types: list[ParamType]
    payloads: list[Payload]
    scan: ScanConfig = Field(default_factory=ScanConfig)
    verdict: VerdictSpec

    @model_validator(mode="after")
    def _check(self) -> "Skill":
        if not self.applicable_types:
            raise ValueError("applicable_types must be non-empty")
        if not self.payloads:
            raise ValueError("payloads must be non-empty")
        ids = [p.id for p in self.payloads]
        if len(ids) != len(set(ids)):
            raise ValueError("payload ids must be unique")
        # SmartDiff learns dynamic noise from repeated baselines -> need >= 2 of them.
        if self.scan.gate.smartdiff_enabled and self.scan.baseline_samples < 2:
            raise ValueError(
                "gate content_threshold/structure_threshold (SmartDiff) require "
                "baseline_samples >= 2"
            )
        return self

    def applies_to(self, param_type: ParamType) -> bool:
        return param_type in self.applicable_types
