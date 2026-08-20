"""The HTTP exchange record passed around the scan pipeline.

Rendering for the LLM prompt now lives in :mod:`agent_gabena.llm.prompt`; this
module holds only the data record.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ExchangePair:
    """One request/response exchange (baseline, probe, or modified)."""

    request_line: str
    request_headers: list[tuple[str, str]] = field(default_factory=list)
    request_body: str = ""
    status_code: int | None = None
    response_headers: list[tuple[str, str]] = field(default_factory=list)
    response_body: str = ""
    elapsed_ms: int | None = None
