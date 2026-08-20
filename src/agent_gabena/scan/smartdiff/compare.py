"""Jaccard comparison of two ParsedResponses (content + structure).

Jaccard over the set of ``key=value`` pairs is O(n) on hashed sets, so it scales
to large bodies (where difflib's SequenceMatcher is O(n^2)) and is order-
insensitive across keys. Text shingles carry local word order inside each key.
"""

from __future__ import annotations

from dataclasses import dataclass

from .parse import ParsedResponse


@dataclass
class SmartDiffResult:
    """Content and structure similarity, each in [0, 1] (1.0 = identical)."""

    content_sim: float
    structure_sim: float

    def is_similar(self, content_threshold: float, structure_threshold: float) -> bool:
        return (self.content_sim >= content_threshold
                and self.structure_sim >= structure_threshold)

    def is_different(self, content_threshold: float, structure_threshold: float) -> bool:
        return not self.is_similar(content_threshold, structure_threshold)


def jaccard(a: set[str], b: set[str]) -> float:
    """|A ∩ B| / |A ∪ B|; two empty sets are defined as identical (1.0)."""
    union = a | b
    if not union:
        return 1.0
    return len(a & b) / len(union)


def compare(a: ParsedResponse, b: ParsedResponse) -> SmartDiffResult:
    return SmartDiffResult(
        content_sim=jaccard(_pairs(a.content), _pairs(b.content)),
        structure_sim=jaccard(_pairs(a.structure), _pairs(b.structure)),
    )


def _pairs(m: dict[str, str]) -> set[str]:
    return {f"{k}={v}" for k, v in m.items()}
