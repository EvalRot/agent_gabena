"""Tests for the LocalOracle (httpx MockTransport — no model server needed)."""

from __future__ import annotations

import json
import logging

import httpx

from agent_gabena.llm import LocalOracle, VerdictRequest


def _req(**kw):
    base = dict(
        vuln_class="sqli",
        param_label="query:id",
        payload="' OR '1'='1",
        criteria="Conclude vulnerable only with a DB error or boolean divergence.",
        signals={"length_delta": 4000},
        baseline_status=200, baseline_headers=[("Content-Type", "application/json")], baseline_body="1 row",
        modified_status=200, modified_headers=[("Content-Type", "application/json")], modified_body="50 rows",
    )
    base.update(kw)
    return VerdictRequest(**base)


def _oracle(handler, **kw):
    return LocalOracle(
        "http://127.0.0.1:11434/v1", "qwen2.5:14b",
        transport=httpx.MockTransport(handler), **kw,
    )


def _chat_response(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


async def test_parses_clean_json_verdict():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return _chat_response('{"vulnerable": true, "confidence": 0.9, "evidence": "50 rows", "reasoning": "boolean divergence"}')

    verdict = await _oracle(handler).judge(_req())
    assert verdict.vulnerable is True
    assert verdict.confidence == 0.9

    body = captured["body"]
    assert captured["url"].endswith("/chat/completions")
    assert body["response_format"] == {"type": "json_object"}
    assert body["max_tokens"] == 512
    assert len(body["messages"]) == 2 and body["messages"][0]["role"] == "system"
    user_msg = body["messages"][-1]["content"]
    assert "' OR '1'='1" in user_msg                  # payload
    assert "boolean divergence" in user_msg           # skill criteria
    assert "50 rows" in user_msg                       # modified body


async def test_custom_skill_prompt_used():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return _chat_response('{"vulnerable": false, "confidence": 0.1}')

    req = _req(system="SYS-CUSTOM", prompt="P {{payload}} B={{baseline}} M={{modified}}")
    await _oracle(handler).judge(req)
    msgs = captured["body"]["messages"]
    assert msgs[0]["content"] == "SYS-CUSTOM"
    assert msgs[1]["content"].startswith("P ' OR '1'='1 B=")
    assert "50 rows" in msgs[1]["content"]


async def test_strips_think_block_and_extracts_json():
    content = "<think>let me reason...</think>\n{\"vulnerable\": false, \"confidence\": 0.2}"
    verdict = await _oracle(lambda r: _chat_response(content)).judge(_req())
    assert verdict.vulnerable is False
    assert verdict.confidence == 0.2


async def test_extracts_json_embedded_in_prose():
    content = 'Here is my verdict: {"vulnerable": true, "confidence": 0.7} — done.'
    verdict = await _oracle(lambda r: _chat_response(content)).judge(_req())
    assert verdict.vulnerable is True
    assert verdict.confidence == 0.7


async def test_confidence_clamped():
    verdict = await _oracle(lambda r: _chat_response('{"vulnerable": true, "confidence": 5}')).judge(_req())
    assert verdict.confidence == 1.0


async def test_unparseable_output_is_safe_negative():
    verdict = await _oracle(lambda r: _chat_response("I cannot answer that.")).judge(_req())
    assert verdict.vulnerable is False
    assert verdict.confidence == 0.0


async def test_large_bodies_fit_the_budget():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return _chat_response('{"vulnerable": false, "confidence": 0.0}')

    big = "".join(f"row {i} value here\n" for i in range(4000))
    req = _req(baseline_body=big, modified_body=big + "SQL syntax error\n")  # near-identical + tiny diff
    await _oracle(handler, num_ctx=2048, max_output_tokens=256, chars_per_token=3.0).judge(req)

    msgs = captured["body"]["messages"]
    total = len(msgs[0]["content"]) + len(msgs[1]["content"])
    budget = int((2048 - 256) * 3.0)
    assert total <= budget                              # whole prompt fits
    assert "SQL syntax error" in msgs[1]["content"]     # the diff survived
    assert "unchanged" in msgs[1]["content"]            # the shared anchor collapsed


async def test_llm_request_logged_at_debug(caplog):
    with caplog.at_level(logging.DEBUG, logger="agent_gabena.llm.oracle"):
        await _oracle(lambda r: _chat_response('{"vulnerable": false, "confidence": 0.0}')).judge(_req())
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "LLM judge" in text          # INFO summary
    assert "LLM request" in text        # DEBUG full prompt
    assert "50 rows" in text            # the modified body is in the logged prompt
