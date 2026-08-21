"""Cheap deterministic gate: does an exchange deserve an (expensive) LLM verdict?

Pure, no I/O. Combines cheap per-response signals (status / length / error /
reflection / timing) with SmartDiff response comparison (dynamic-noise
calibrated). Fires on **OR** of any configured condition. Defaults are biased
toward false positives — better to spend an LLM verdict than to miss a finding.

The gate only decides *whether* to call the LLM; the LLM later receives the raw
responses, never the masked ones.

Note on thresholds: because SmartDiff masking is exact set-subtraction, the
cleaned baselines are identical to each other, so there is no residual "baseline
noise" to self-calibrate against (unlike sqlmap's regex-anchor masking). The
decision therefore reduces to ``similarity < threshold``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..skills.base import GateSpec, Payload
from .distill import ExchangePair
from .smartdiff import (
    Mask,
    ParsedResponse,
    build_dynamic_mask,
    build_reflection_mask,
    build_substring_mask,
    compare,
    parse,
)


@dataclass
class GateResult:
    """Outcome of the gate for a set of modified exchanges."""

    suspicious: bool
    signals: dict[str, Any] = field(default_factory=dict)
    evidence: str = ""
    trigger_payload_ids: list[int] = field(default_factory=list)


def evaluate_gate(
    gate: GateSpec,
    baselines: list[ExchangePair],
    modified: list[tuple[Payload, ExchangePair]],
    *,
    probe: ExchangePair | None = None,
    probe_marker: str | None = None,
) -> GateResult:
    """Decide whether any *modified* exchange is worth an LLM verdict.

    *baselines* are repeated unmodified responses (>= 2 enables SmartDiff noise
    calibration). *probe* is an unmodified request carrying *probe_marker* at the
    insertion point, used to mask reflected input.
    """
    base_ex = baselines[0] if baselines else None
    base_elapsed = _max_baseline_elapsed(baselines)
    sd = _SmartDiffCtx.build(gate, baselines, probe, probe_marker) if gate.smartdiff_enabled else None

    per_payload: dict[int, dict[str, Any]] = {}
    triggers: list[int] = []
    evidence_parts: list[str] = []

    for payload, ex in modified:
        reasons: list[str] = []
        info: dict[str, Any] = {}

        _cheap_signals(gate, base_ex, base_elapsed, payload, ex, reasons, info)
        if sd is not None:
            sd.evaluate(payload, ex, reasons, info)

        per_payload[payload.id] = info
        if reasons:
            triggers.append(payload.id)
            evidence_parts.append(f"payload {payload.id}: " + "; ".join(reasons))

    return GateResult(
        suspicious=bool(triggers),
        signals={"per_payload": per_payload},
        evidence="\n".join(evidence_parts),
        trigger_payload_ids=triggers,
    )


# ---- cheap per-response signals --------------------------------------------


def _max_baseline_elapsed(baselines: list[ExchangePair]) -> int | None:
    """Slowest normal response time across baselines (None if unknown)."""
    vals = [b.elapsed_ms for b in baselines if b.elapsed_ms is not None]
    return max(vals) if vals else None


def _cheap_signals(
    gate: GateSpec,
    base_ex: ExchangePair | None,
    base_elapsed: int | None,
    payload: Payload,
    ex: ExchangePair,
    reasons: list[str],
    info: dict[str, Any],
) -> None:
    mod_body = ex.response_body or ""
    base_body = base_ex.response_body if base_ex else None

    if gate.status_change and base_ex is not None and ex.status_code != base_ex.status_code:
        reasons.append(f"status {base_ex.status_code}->{ex.status_code}")
    if gate.status_in and ex.status_code in gate.status_in:
        reasons.append(f"status in {gate.status_in} ({ex.status_code})")
    if gate.header_change and base_ex is not None:
        base_names = {n.lower() for n, _ in (base_ex.response_headers or [])}
        mod_names = {n.lower() for n, _ in (ex.response_headers or [])}
        if base_names != mod_names:
            reasons.append(
                f"headers changed (+{sorted(mod_names - base_names)} "
                f"-{sorted(base_names - mod_names)})"
            )
    for pat in gate.error_patterns:
        if _matches(pat, mod_body) and not (base_body and _matches(pat, base_body)):
            reasons.append(f"error pattern {pat!r}")
            break
    if gate.reflect and payload.value and payload.value in mod_body:
        reasons.append("payload reflected")
    if gate.time_delay and payload.delay_ms is not None and ex.elapsed_ms is not None:
        # Cheap, FP-biased: fire when the response is at least as slow as the delay the
        # payload injects. The baseline timing is recorded (not gated on) so the oracle
        # can reject generally-slow endpoints where the delta is small.
        info["elapsed_ms"] = ex.elapsed_ms
        if base_elapsed is not None:
            info["baseline_elapsed_ms"] = base_elapsed
            info["elapsed_delta_ms"] = ex.elapsed_ms - base_elapsed
        if ex.elapsed_ms >= payload.delay_ms:
            reasons.append(f"elapsed {ex.elapsed_ms}ms >= payload delay {payload.delay_ms}ms")
    if (gate.time_threshold_ms is not None and ex.elapsed_ms is not None
            and ex.elapsed_ms >= gate.time_threshold_ms):
        reasons.append(f"elapsed {ex.elapsed_ms}ms >= {gate.time_threshold_ms}")


def _matches(pattern: str, text: str) -> bool:
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in text.lower()


# ---- SmartDiff context (masks + cleaned baseline) --------------------------


@dataclass
class _SmartDiffCtx:
    baseline: ParsedResponse            # canonical baseline, dynamic+reflection masked
    mask: Mask                          # dynamic (+ reflection) mask
    gate: GateSpec

    @classmethod
    def build(cls, gate, baselines, probe, probe_marker):
        if not baselines:
            return None
        parsed = [parse(b) for b in baselines]
        mask = build_dynamic_mask(parsed)
        if probe is not None and probe_marker:
            mask = mask.union(build_reflection_mask(parse(probe), probe_marker))
        return cls(mask.apply(parsed[0]), mask, gate)

    def evaluate(self, payload, ex, reasons, info):
        parsed_mod = parse(ex)
        # Neutralize the payload's own echo symmetrically: drop the insertion-point
        # key(s) from BOTH sides so reflection is never read as divergence.
        extra = build_substring_mask(parsed_mod, [payload.value])
        base = extra.apply(self.baseline)
        mod = extra.apply(self.mask.apply(parsed_mod))
        result = compare(base, mod)
        info["content_sim"] = round(result.content_sim, 4)
        info["structure_sim"] = round(result.structure_sim, 4)

        ct, st = self.gate.content_threshold, self.gate.structure_threshold
        if ct is not None and result.content_sim < ct:
            reasons.append(f"content diverged (sim={result.content_sim:.2f} < {ct})")
        if st is not None and result.structure_sim < st:
            reasons.append(f"structure diverged (sim={result.structure_sim:.2f} < {st})")
