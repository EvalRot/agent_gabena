"""Phase 1: collect candidate requests + parameters from Burp into SQLite."""

from .collector import CollectStats, collect, compute_signature

__all__ = ["CollectStats", "collect", "compute_signature"]
