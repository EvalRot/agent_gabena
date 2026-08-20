"""Tests for the oracle prompt builder + diff-aware compaction."""

from __future__ import annotations

from agent_gabena.llm.oracle import VerdictRequest
from agent_gabena.llm.prompt import (
    Budget,
    _collapse_anchors,
    _fit_two,
    build_messages,
    compact_headers,
)


def _req(**kw):
    base = dict(vuln_class="sqli", param_label="query:id", payload="pp", criteria="crit",
                baseline_body="", modified_body="")
    base.update(kw)
    return VerdictRequest(**base)


def test_collapse_anchors_collapses_shared_run():
    shared = "".join(f"line {i}\n" for i in range(500))
    a = shared + "TAIL-A\n"
    b = shared + "TAIL-B\n"
    ca, cb = _collapse_anchors(a, b)
    assert "unchanged" in ca and "unchanged" in cb           # shared line-run collapsed
    assert len(ca) < len(a) // 2 and len(cb) < len(b) // 2
    assert "TAIL-A" in ca and "TAIL-B" in cb                 # differing tail kept verbatim


def test_fit_two_donates_slack_from_small_body():
    a = "a" * 100
    b = "b" * 10_000
    fa, fb = _fit_two(a, b, 2000)
    assert fa == a                       # small one kept fully
    assert len(fb) <= 2000 - len(a) + 5  # big one truncated into the remainder
    assert "omitted" in fb


def test_compact_headers_drops_unchanged_boilerplate():
    base = [("Content-Type", "application/json"), ("Date", "x"), ("Server", "nginx")]
    mod = [("Content-Type", "application/json"), ("Date", "y"), ("Server", "nginx"), ("Set-Cookie", "s=1")]
    b, m = compact_headers(base, mod)
    bnames = {n.lower() for n, _ in b}
    mnames = {n.lower() for n, _ in m}
    assert "server" not in bnames        # unchanged boilerplate dropped
    assert "content-type" in bnames      # key header kept
    assert "date" in bnames              # changed value kept
    assert "set-cookie" in mnames        # only-in-modified kept


def test_build_messages_fills_placeholders_and_fits_budget():
    big = "".join(f"row {i} value here\n" for i in range(4000))
    req = _req(baseline_body=big, modified_body=big + "SQL syntax ERRTOKEN\n",
               baseline_headers=[("Content-Type", "application/json")],
               modified_headers=[("Content-Type", "application/json")])
    budget = Budget(num_ctx=2048, max_output_tokens=256, chars_per_token=3.0)
    msgs = build_messages(req, budget)
    total = len(msgs[0]["content"]) + len(msgs[1]["content"])
    assert total <= budget.prompt_char_budget
    user = msgs[1]["content"]
    assert "pp" in user and "ERRTOKEN" in user and "unchanged" in user


def test_custom_templates_used_verbatim():
    req = _req(system="SYS", prompt="U {{payload}} {{baseline}} {{modified}}",
               baseline_body="bb", modified_body="mm")
    msgs = build_messages(req, Budget())
    assert msgs[0]["content"] == "SYS"
    user = msgs[1]["content"]
    assert user.startswith("U pp ")
    assert "bb" in user and "mm" in user
