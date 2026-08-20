"""SmartDiff: noise-calibrated structural + content comparison of HTTP responses.

Pipeline (all pure, no I/O):

    parse(exchange) -> ParsedResponse            # content/structure maps
    build_dynamic_mask(baselines)                # drop keys that vary across baselines
    build_reflection_mask(probe, marker)         # drop keys that echo injected input
    compare(cleaned_a, cleaned_b) -> SmartDiffResult   # Jaccard content + structure

Ported from EvlrtScan's SmartDiff and improved: empirical-only noise removal
(no pattern heuristics), status/headers folded into structure, a graded text
shingle fallback, and O(n) Jaccard that scales to large bodies. The executor
(phase 3) does the request I/O; the gate (:mod:`agent_gabena.scan.gate`) combines
this with cheap per-response signals.
"""

from .compare import SmartDiffResult, compare, jaccard
from .mask import Mask, build_dynamic_mask, build_reflection_mask, build_substring_mask
from .parse import SHINGLE_K, ParsedResponse, parse

__all__ = [
    "ParsedResponse",
    "parse",
    "SHINGLE_K",
    "Mask",
    "build_dynamic_mask",
    "build_reflection_mask",
    "build_substring_mask",
    "SmartDiffResult",
    "compare",
    "jaccard",
]
