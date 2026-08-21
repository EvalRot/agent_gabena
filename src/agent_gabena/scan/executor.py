"""SkillExecutor: the per-target scan step (send → gate → judge).

For one insertion point of one skill:

1. send ``scan.baseline_samples`` baseline requests (cached per endpoint),
2. if the skill uses SmartDiff, send one reflection probe (cached per point),
3. send each payload as a modified request (encoding/json_type aware),
4. run the cheap deterministic gate (:func:`agent_gabena.scan.gate.evaluate_gate`)
   — status/headers on the raw responses, body via SmartDiff,
5. for payloads that trip the gate, ask the LLM oracle on the **raw** responses.

The executor performs NO database writes — it returns a ``ScanResult`` that the
``run_scan`` harness persists centrally. Baselines/probes are memoized on the
instance (with per-key locks) so multiple skills hitting the same endpoint/point
don't re-send them.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from typing import Any

from ..llm.oracle import Verdict, VerdictRequest
from .distill import ExchangePair
from .gate import evaluate_gate
from .scanner import ScanResult, ScanTarget

log = logging.getLogger(__name__)


class SkillExecutor:
    """Executes scan targets for a set of skills. Awaitable-callable for ``run_scan``."""

    def __init__(self, client: Any, skills: dict[str, Any], oracle: Any,
                 *, confirm_with_llm: bool = True) -> None:
        self._client = client
        self._skills = skills
        self._oracle = oracle
        self._confirm = confirm_with_llm
        # Memoized control traffic, shared across targets of one scan run.
        self._baseline_cache: dict[int, list[ExchangePair]] = {}   # by endpoint_id
        self._probe_cache: dict[int, tuple[ExchangePair, str]] = {}  # by insertion_point_id
        self._locks: dict[str, asyncio.Lock] = {}

    async def __call__(self, target: ScanTarget) -> ScanResult:
        return await self.execute(target)

    async def execute(self, target: ScanTarget) -> ScanResult:
        skill = self._skills.get(target.vuln_class)
        if skill is None:
            return self._error(target, f"no skill for vuln_class '{target.vuln_class}'")
        if not target.request_raw:
            return self._error(target, "no stored request bytes (re-run collect to store request_raw)")
        if target.port is None:
            return self._error(target, "target has no port")

        gate = skill.scan.gate
        baselines = await self._baselines(target, skill.scan.baseline_samples)
        probe: ExchangePair | None = None
        marker: str | None = None
        if gate.smartdiff_enabled:
            probe, marker = await self._probe(target)

        modified: list[tuple[Any, ExchangePair]] = []
        for payload in skill.payloads:
            modified.append((payload, self._to_pair(await self._send_payload(target, payload))))

        result = evaluate_gate(gate, baselines, modified, probe=probe, probe_marker=marker)
        self._log_gate(target, result)
        if not result.suspicious:
            return ScanResult(target.insertion_point_id, target.vuln_class, "done")

        confirm = skill.scan.confirm_with_llm
        if confirm is None:
            confirm = self._confirm
        base = baselines[0] if baselines else None
        b_status = base.status_code if base else None
        b_headers = base.response_headers if base else []
        b_body = base.response_body if base else ""
        per_payload = result.signals.get("per_payload", {})

        best: tuple[Verdict, str] | None = None
        for payload, ex in modified:
            if payload.id not in result.trigger_payload_ids:
                continue
            if confirm and self._oracle is not None:
                verdict = await self._oracle.judge(VerdictRequest(
                    vuln_class=skill.vuln_class,
                    param_label=f"{target.type.value}:{target.name}",
                    payload=payload.value,
                    criteria=skill.verdict.criteria,
                    false_positive_notes=skill.verdict.false_positive_notes,
                    signals=per_payload.get(payload.id, {}),
                    baseline_status=b_status, baseline_headers=b_headers, baseline_body=b_body,
                    modified_status=ex.status_code, modified_headers=ex.response_headers,
                    modified_body=ex.response_body,
                    system=skill.verdict.system, prompt=skill.verdict.prompt,
                ))
            else:
                verdict = Verdict(
                    vulnerable=True, confidence=0.5,
                    evidence=result.evidence, reasoning="deterministic gate (no LLM)",
                )
            log.info("  verdict payload#%s vulnerable=%s confidence=%.2f",
                     payload.id, verdict.vulnerable, verdict.confidence)
            if verdict.vulnerable and (best is None or verdict.confidence > best[0].confidence):
                best = (verdict, payload.value)

        model = getattr(self._oracle, "model", None)
        if best is not None:
            verdict, payload_value = best
            return ScanResult(target.insertion_point_id, target.vuln_class, "done",
                              verdict=verdict, payload=payload_value, model=model)
        return ScanResult(target.insertion_point_id, target.vuln_class, "done")

    # ---- logging -------------------------------------------------------

    @staticmethod
    def _log_gate(target: ScanTarget, result: Any) -> None:
        loc = f"{target.method} {target.url} ¶ {target.type.value}:{target.name}"
        if result.suspicious:
            log.info("gate HIT [%s] %s", target.vuln_class, loc)
            for line in result.evidence.splitlines():
                log.info("    %s", line)
        else:
            log.debug("gate miss [%s] %s", target.vuln_class, loc)
        for pid, info in result.signals.get("per_payload", {}).items():
            if "content_sim" in info:
                log.debug("    payload#%s content_sim=%.3f structure_sim=%.3f",
                          pid, info["content_sim"], info.get("structure_sim", 1.0))

    # ---- cached control traffic ----------------------------------------

    def _lock(self, key: str) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = self._locks[key] = asyncio.Lock()
        return lock

    async def _baselines(self, target: ScanTarget, n: int) -> list[ExchangePair]:
        """N baseline responses for the target's endpoint (sent once, then cached).

        Always sends at least one baseline: the oracle needs a reference response
        (status/body) and a normal-latency reading regardless of what the skill declares.
        """
        n = max(1, n)
        async with self._lock(f"base:{target.endpoint_id}"):
            have = self._baseline_cache.setdefault(target.endpoint_id, [])
            while len(have) < n:
                have.append(self._to_pair(await self._send(target)))
            return have[:n]

    async def _probe(self, target: ScanTarget) -> tuple[ExchangePair, str]:
        """A reflection probe (unique marker at the point), sent once per point."""
        async with self._lock(f"probe:{target.insertion_point_id}"):
            cached = self._probe_cache.get(target.insertion_point_id)
            if cached is not None:
                return cached
            marker = "evlrt" + secrets.token_hex(6)
            resp = await self._client.send_request(
                target.request_raw, target.host, target.port, secure=target.secure,
                insertion_point=self._insertion_point(target), payload=marker, strategy="append")
            pair = self._to_pair(resp)
            self._probe_cache[target.insertion_point_id] = (pair, marker)
            return pair, marker

    # ---- send helpers --------------------------------------------------

    @staticmethod
    def _insertion_point(target: ScanTarget) -> dict[str, Any]:
        ip: dict[str, Any] = {"type": target.type.value, "name": target.name}
        if target.json_path:
            ip["json_path"] = target.json_path
        return ip

    async def _send(self, target: ScanTarget) -> dict[str, Any]:
        return await self._client.send_request(
            target.request_raw, target.host, target.port, secure=target.secure)

    async def _send_payload(self, target: ScanTarget, payload: Any) -> dict[str, Any]:
        return await self._client.send_request(
            target.request_raw, target.host, target.port, secure=target.secure,
            insertion_point=self._insertion_point(target),
            payload=payload.value, strategy=payload.strategy.value,
            encoding=payload.encoding.value, json_type=payload.json_type)

    @staticmethod
    def _to_pair(resp: dict[str, Any]) -> ExchangePair:
        headers = [(h.get("name", ""), h.get("value", "")) for h in (resp.get("response_headers") or [])]
        body = (resp.get("response_body") or {}).get("content", "") or ""
        return ExchangePair(
            request_line=resp.get("request_line", ""),
            status_code=resp.get("status_code"),
            response_headers=headers,
            response_body=body,
            elapsed_ms=resp.get("elapsed_ms"),
        )

    @staticmethod
    def _error(target: ScanTarget, msg: str) -> ScanResult:
        return ScanResult(target.insertion_point_id, target.vuln_class, "error", error=msg)
