"""Phase 3 (verdict) — the local LLM oracle interface.

The oracle is the ONLY place the LLM is invoked. It takes a distilled,
structured comparison and returns a strict JSON verdict. Keeping the model's job
this narrow is what makes a <=14B local model fast and reliable here. The
concrete OpenAI-compatible client (Ollama by default) lands with phase 3.
"""

from .oracle import LocalOracle, Oracle, Verdict, VerdictRequest

__all__ = ["LocalOracle", "Oracle", "Verdict", "VerdictRequest"]
