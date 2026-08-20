"""Hidden-parameter discovery via x8.

Runs the external x8 fuzzer in parallel across collected endpoints, records which
endpoints were scanned (``endpoints.x8_status``) and which insertion points x8
discovered (``insertion_points.source = 'x8'``), and shuts down cleanly on Ctrl+C.
"""

from .discovery import DiscoveryStats, discover
from .runner import X8Result, X8Runner, X8Target, parse_x8_output

__all__ = [
    "DiscoveryStats",
    "discover",
    "X8Result",
    "X8Runner",
    "X8Target",
    "parse_x8_output",
]
