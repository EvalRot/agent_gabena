"""Noise masks over ParsedResponse maps.

Masking is **set subtraction by key** — noisy keys (dynamic values, reflected
input, echoed payload) are dropped from both the content and structure maps
before comparison. No placeholders are introduced, so nothing artificial ever
reaches the LLM (the LLM is handed the raw responses).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .parse import ParsedResponse

_MISSING = object()


@dataclass
class Mask:
    """Keys to drop from a ParsedResponse's content/structure maps."""

    content: set[str] = field(default_factory=set)
    structure: set[str] = field(default_factory=set)

    def union(self, other: "Mask") -> "Mask":
        return Mask(self.content | other.content, self.structure | other.structure)

    def apply(self, parsed: ParsedResponse) -> ParsedResponse:
        return ParsedResponse(
            content={k: v for k, v in parsed.content.items() if k not in self.content},
            structure={k: v for k, v in parsed.structure.items() if k not in self.structure},
        )


def build_dynamic_mask(baselines: list[ParsedResponse]) -> Mask:
    """Keys that are NOT identical across all N baselines = dynamic noise.

    Catches changed values, numeric drift (each value distinct -> unstable), and
    intermittent keys (present in some baselines only). Empirical only — no
    pattern heuristics. Returns an empty mask when there are < 2 baselines.
    """
    if len(baselines) < 2:
        return Mask()
    return Mask(
        content=_unstable_keys([b.content for b in baselines]),
        structure=_unstable_keys([b.structure for b in baselines]),
    )


def build_reflection_mask(probe: ParsedResponse, marker: str) -> Mask:
    """Keys of the probe whose key or value contains the unique marker (input echo)."""
    return _substr_mask(probe, [marker])


def build_substring_mask(parsed: ParsedResponse, substrings: list[str]) -> Mask:
    """Keys whose key or value contains any of *substrings* (e.g. the payload text)."""
    return _substr_mask(parsed, substrings)


# ---- helpers ---------------------------------------------------------------


def _unstable_keys(maps: list[dict[str, str]]) -> set[str]:
    keys: set[str] = set()
    for m in maps:
        keys |= m.keys()
    unstable: set[str] = set()
    first = maps[0]
    for k in keys:
        ref = first.get(k, _MISSING)
        if any(m.get(k, _MISSING) != ref for m in maps[1:]):
            unstable.add(k)
    return unstable


def _substr_mask(parsed: ParsedResponse, substrings: list[str]) -> Mask:
    subs = [s.lower() for s in substrings if s]
    if not subs:
        return Mask()

    def hits(m: dict[str, str]) -> set[str]:
        return {
            k for k, v in m.items()
            if any(s in k.lower() or s in v.lower() for s in subs)
        }

    return Mask(content=hits(parsed.content), structure=hits(parsed.structure))
