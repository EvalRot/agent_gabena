"""Prompt building for the oracle: template fill + fit baseline/modified to context.

Pure, no I/O and no ``scan`` imports (works on primitive fields). The key move is
**diff-aware compaction**: long runs that are identical between baseline and
modified (anchors) are collapsed to ``…[N unchanged]…`` while the differing
regions are kept verbatim. Because a suspicious baseline/modified pair is usually
near-identical, this shrinks two large bodies to roughly their differences, so
they fit a small model's context. A hard head+tail truncation is the last resort.

Skills own the whole prompt (system + user) via ``{{...}}`` placeholders; the
defaults here are used when a skill leaves them unset.
"""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from typing import Any

# Compaction tunables.
ANCHOR_MIN = 160          # collapse shared line-runs whose text is longer than this
MAX_DIFF_INPUT = 200_000  # pre-cap bodies before diffing (guards difflib cost)
_SAFETY = 0.95            # use 95% of the char budget

_KEY_HEADERS = {"content-type", "location", "www-authenticate"}

DEFAULT_SYSTEM = (
    "You are a precise web application security analyst. Given a baseline HTTP response and the "
    "response after injecting a payload at one insertion point, decide whether the evidence shows "
    "the named vulnerability class is actually present. Be CONSERVATIVE: only conclude vulnerable "
    "with concrete evidence per the criteria; generic errors, WAF blocks, and unrelated dynamic "
    "differences are NOT proof. Reply with ONLY a JSON object: "
    '{"vulnerable": bool, "confidence": number 0..1, "evidence": string, "reasoning": string}.'
)

DEFAULT_PROMPT = (
    "Vulnerability class: {{vuln_class}}\n"
    "Insertion point: {{param}}\n"
    "Injected payload: {{payload}}\n\n"
    "Detection criteria:\n{{criteria}}\n\n"
    "False-positive guidance:\n{{false_positive_notes}}\n\n"
    "Deterministic signals (JSON): {{signals}}\n\n"
    "BASELINE response:\n{{baseline}}\n\n"
    "MODIFIED response (after payload):\n{{modified}}\n\n"
    "Return the JSON verdict now."
)


@dataclass
class Budget:
    num_ctx: int = 16384
    max_output_tokens: int = 512
    chars_per_token: float = 3.0

    @property
    def prompt_char_budget(self) -> int:
        return int(max(self.num_ctx - self.max_output_tokens, 0) * self.chars_per_token)


def build_messages(request: Any, budget: Budget) -> list[dict[str, str]]:
    """Build [system, user] chat messages, fitting the two responses to *budget*."""
    non_body = _non_body_map(request)
    system = _fill(request.system or DEFAULT_SYSTEM, non_body)
    user_tmpl = request.prompt or DEFAULT_PROMPT

    scaffold = _fill(user_tmpl, {**non_body, "baseline": "", "modified": ""})
    overhead = len(system) + len(scaffold)
    avail = max(int(budget.prompt_char_budget * _SAFETY) - overhead, 0)

    b_hdrs, m_hdrs = compact_headers(request.baseline_headers, request.modified_headers)
    b_head = _head(request.baseline_status, b_hdrs)
    m_head = _head(request.modified_status, m_hdrs)
    body_avail = max(avail - len(b_head) - len(m_head) - 64, 0)  # 64 ≈ labels/newlines

    cb, cm = _collapse_anchors(request.baseline_body or "", request.modified_body or "")
    cb, cm = _fit_two(cb, cm, body_avail)

    baseline = f"{b_head}\nbody ({len(request.baseline_body or '')} bytes):\n{cb}"
    modified = f"{m_head}\nbody ({len(request.modified_body or '')} bytes):\n{cm}"
    user = _fill(user_tmpl, {**non_body, "baseline": baseline, "modified": modified})
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


# ---- template fill ---------------------------------------------------------


def _non_body_map(r: Any) -> dict[str, str]:
    return {
        "payload": r.payload or "",
        "criteria": (r.criteria or "").strip(),
        "false_positive_notes": (r.false_positive_notes or "").strip(),
        "param": r.param_label or "",
        "vuln_class": r.vuln_class or "",
        "signals": json.dumps(r.signals, ensure_ascii=False),
    }


def _fill(template: str, mapping: dict[str, str]) -> str:
    out = template
    for key, value in mapping.items():
        out = out.replace("{{" + key + "}}", value)
    return out


# ---- rendering + compaction ------------------------------------------------


def _head(status: int | None, headers: list[tuple[str, str]]) -> str:
    lines = [f"status={status}"]
    lines += [f"{name}: {value}" for name, value in headers]
    return "\n".join(lines)


def compact_headers(base, mod):
    """Keep only headers whose name is key OR whose value differs between the two."""
    def keep(headers, other):
        omap = {n.lower(): v for n, v in other}
        return [(n, v) for n, v in headers if n.lower() in _KEY_HEADERS or omap.get(n.lower()) != v]

    return keep(base, mod), keep(mod, base)


def _collapse_anchors(a: str, b: str) -> tuple[str, str]:
    """Collapse shared LINE runs into '…[N unchanged]…' in both strings.

    Line-based (not char-based) so it is fast and immune to difflib's quadratic
    blow-up on inputs with long repeated runs. Bodies with no newlines (e.g.
    minified JSON) won't collapse here — the size cap then truncates them.
    """
    al = _precap(a).splitlines(keepends=True)
    bl = _precap(b).splitlines(keepends=True)
    sm = difflib.SequenceMatcher(None, al, bl)
    a_out: list[str] = []
    b_out: list[str] = []
    ai = bi = 0
    for i, j, size in sm.get_matching_blocks():
        a_out.extend(al[ai:i])   # differing lines (verbatim)
        b_out.extend(bl[bi:j])
        shared = al[i:i + size]
        text = "".join(shared)
        if size > 2 and len(text) > ANCHOR_MIN:
            omitted = len(text) - len(shared[0]) - len(shared[-1])
            collapsed = f"{shared[0]}…[{omitted} unchanged]…\n{shared[-1]}"
            a_out.append(collapsed)
            b_out.append(collapsed)
        else:
            a_out.extend(shared)
            b_out.extend(shared)
        ai, bi = i + size, j + size
    return "".join(a_out), "".join(b_out)


def _precap(text: str) -> str:
    if len(text) <= MAX_DIFF_INPUT:
        return text
    half = MAX_DIFF_INPUT // 2
    return text[:half] + text[-half:]


def _fit_two(a: str, b: str, avail: int) -> tuple[str, str]:
    """Fit two strings into *avail* chars total; a small one donates its slack."""
    if avail <= 0:
        return "", ""
    if len(a) + len(b) <= avail:
        return a, b
    half = avail // 2
    if len(a) <= half:
        return a, _truncate(b, avail - len(a))
    if len(b) <= half:
        return _truncate(a, avail - len(b)), b
    return _truncate(a, half), _truncate(b, avail - half)


def _truncate(text: str, n: int) -> str:
    if len(text) <= n:
        return text
    if n <= 0:
        return ""
    marker = f"…[{len(text) - n} omitted]…"
    keep = max(n - len(marker), 0)
    head = keep // 2
    tail = keep - head
    return text[:head] + marker + (text[-tail:] if tail else "")
