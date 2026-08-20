"""Phase 2/3 (scan) — direct candidate selection + execution.

Candidates are selected on the fly (no separate planner); the parallel/graceful-
shutdown harness (``run_scan``) executes them via a ``SkillExecutor`` that sends
baselines/probe/payloads through Burp, runs the cheap deterministic gate
(``evaluate_gate`` over ``scan.smartdiff``), and judges gated exchanges with the
LLM oracle. Execution needs the EvlrtScan ``send_request`` MCP tool (probed at
runtime by the CLI).
"""

from .distill import ExchangePair
from .executor import SkillExecutor
from .gate import GateResult, evaluate_gate
from .scanner import (
    UNAVAILABLE_REASON,
    ScanResult,
    ScanStats,
    ScanTarget,
    run_scan,
    select_targets,
)

__all__ = [
    "ExchangePair",
    "SkillExecutor",
    "GateResult",
    "evaluate_gate",
    "UNAVAILABLE_REASON",
    "ScanResult",
    "ScanStats",
    "ScanTarget",
    "run_scan",
    "select_targets",
]
