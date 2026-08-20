"""Parse an HTTP response into content/structure maps for SmartDiff.

Two maps per response, both ``dict[str, str]`` so noise masking can drop entries
by KEY (a JSON path or a text shingle):

* ``content``   — *what is shown*: JSON leaf values keyed by path, or text shingles.
* ``structure`` — *the shape*: JSON node types keyed by path (BODY SHAPE ONLY).

SmartDiff compares the response **body** only. HTTP status and response headers
are handled separately by the gate as cheap checks on the raw response, so they
are deliberately NOT folded in here (no double counting).

Body-type dispatch is by Content-Type with a body sniff fallback; anything that
is not JSON is treated as text (structural HTML/XML parsing is a later stage).
Parsing never raises — a malformed body falls back to the text path.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from ..distill import ExchangePair

# Length (in words) of a text shingle. Larger k -> more sensitive to change.
SHINGLE_K = 3

_WORD_RE = re.compile(r"\w+", re.UNICODE)
_WS_RE = re.compile(r"\s+")


@dataclass
class ParsedResponse:
    """A response reduced to a content map and a structure map (keyed for masking)."""

    content: dict[str, str] = field(default_factory=dict)
    structure: dict[str, str] = field(default_factory=dict)


def parse(exchange: ExchangePair) -> ParsedResponse:
    """Reduce *exchange* to content/structure maps. Never raises."""
    body = exchange.response_body or ""
    content_type = _content_type(exchange)
    parsed = ParsedResponse()

    if _looks_json(body, content_type):
        try:
            root = json.loads(body)
        except (ValueError, TypeError):
            _parse_text(body, parsed)
        else:
            _flatten_json(root, "$", parsed)
    else:
        _parse_text(body, parsed)

    return parsed


# ---- helpers ---------------------------------------------------------------


def _normalize(value: str) -> str:
    """Trim, collapse whitespace, lowercase (case/whitespace-insensitive compare)."""
    return _WS_RE.sub(" ", (value or "").strip()).lower()


def _content_type(exchange: ExchangePair) -> str:
    for name, val in exchange.response_headers or []:
        if name.lower() == "content-type":
            return (val or "").lower()
    return ""


def _looks_json(body: str, content_type: str) -> bool:
    if "json" in content_type:
        return True
    if content_type:  # an explicit, non-JSON content type
        return False
    return body.lstrip()[:1] in ("{", "[")


def _flatten_json(node, path: str, parsed: ParsedResponse) -> None:
    if isinstance(node, dict):
        parsed.structure[path] = "object"
        for key in sorted(node.keys()):
            _flatten_json(node[key], f"{path}.{key}", parsed)
    elif isinstance(node, list):
        parsed.structure[path] = "array"
        for i, item in enumerate(node):
            _flatten_json(item, f"{path}[{i}]", parsed)
    elif node is None:
        parsed.structure[path] = "null"
        parsed.content[path] = "null"
    elif isinstance(node, bool):  # bool before int: bool is a subclass of int
        parsed.structure[path] = "boolean"
        parsed.content[path] = "true" if node else "false"
    elif isinstance(node, (int, float)):
        parsed.structure[path] = "number"
        parsed.content[path] = _normalize(str(node))
    else:
        parsed.structure[path] = "string"
        parsed.content[path] = _normalize(str(node))


def _parse_text(body: str, parsed: ParsedResponse) -> None:
    words = _WORD_RE.findall(_normalize(body))
    if not words:
        return
    if len(words) < SHINGLE_K:
        parsed.content[f"shingle:{' '.join(words)}"] = ""
        return
    for i in range(len(words) - SHINGLE_K + 1):
        parsed.content[f"shingle:{' '.join(words[i:i + SHINGLE_K])}"] = ""
