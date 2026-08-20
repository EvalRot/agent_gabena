"""Oracle contract: a raw baseline/modified pair in, a strict JSON verdict out.

The oracle is the only place the LLM is invoked. The prompt (system + user) is
built by :mod:`agent_gabena.llm.prompt`, which fills the skill's template and
fits the two responses into the model's context window.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, Field

from .prompt import Budget, build_messages

log = logging.getLogger(__name__)


class VerdictRequest(BaseModel):
    """Everything the oracle needs to judge one payload attempt.

    ``baseline_*``/``modified_*`` are the **raw** exchange parts (status/headers/
    body); the prompt builder renders and compacts them. ``system``/``prompt`` are
    the skill's prompt templates (None → built-in defaults).
    """

    vuln_class: str
    param_label: str
    payload: str
    criteria: str
    false_positive_notes: str | None = None
    signals: dict[str, Any] = Field(default_factory=dict)

    baseline_status: int | None = None
    baseline_headers: list[tuple[str, str]] = Field(default_factory=list)
    baseline_body: str = ""
    modified_status: int | None = None
    modified_headers: list[tuple[str, str]] = Field(default_factory=list)
    modified_body: str = ""

    system: str | None = None
    prompt: str | None = None


class Verdict(BaseModel):
    """The oracle's structured judgment."""

    vulnerable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str = ""
    reasoning: str = ""


class Oracle(Protocol):
    """Judges a single attempt. Implementations call the local LLM."""

    async def judge(self, request: VerdictRequest) -> Verdict: ...


class LocalOracle:
    """Oracle backed by a local, OpenAI-compatible endpoint (Ollama by default).

    Uses httpx directly (no SDK). Accepts an optional httpx transport for tests.
    """

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str = "ollama",
        temperature: float = 0.0,
        timeout: float = 180.0,
        num_ctx: int = 16384,
        max_output_tokens: int = 512,
        chars_per_token: float = 3.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._temperature = temperature
        self._timeout = timeout
        self._budget = Budget(num_ctx, max_output_tokens, chars_per_token)
        self._transport = transport

    @property
    def model(self) -> str:
        return self._model

    async def judge(self, request: VerdictRequest) -> Verdict:
        messages = build_messages(request, self._budget)
        prompt_chars = sum(len(m["content"]) for m in messages)
        log.info("LLM judge [%s] %s payload=%r (%d prompt chars, model=%s)",
                 request.vuln_class, request.param_label, request.payload, prompt_chars, self._model)
        if log.isEnabledFor(logging.DEBUG):
            log.debug("LLM request:\n%s",
                      "\n---\n".join(f"[{m['role']}]\n{m['content']}" for m in messages))
        body = {
            "model": self._model,
            "temperature": self._temperature,
            "stream": False,
            "max_tokens": self._budget.max_output_tokens,
            "response_format": {"type": "json_object"},
            "messages": messages,
        }
        headers = {"Authorization": f"Bearer {self._api_key}"}
        async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
            resp = await client.post(
                f"{self._base_url}/chat/completions", json=body, headers=headers
            )
        try:
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
        except Exception as exc:  # unexpected transport/shape
            return Verdict(vulnerable=False, confidence=0.0, reasoning=f"oracle error: {exc}")
        return _to_verdict(content)


def _to_verdict(content: str) -> Verdict:
    data = _extract_json(content)
    if not isinstance(data, dict):
        return Verdict(vulnerable=False, confidence=0.0, reasoning="unparseable oracle output")
    try:
        confidence = float(data.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))
    return Verdict(
        vulnerable=bool(data.get("vulnerable", False)),
        confidence=confidence,
        evidence=str(data.get("evidence", "") or ""),
        reasoning=str(data.get("reasoning", "") or ""),
    )


def _extract_json(text: str) -> Any:
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL | re.IGNORECASE).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except json.JSONDecodeError:
                return None
    return None
