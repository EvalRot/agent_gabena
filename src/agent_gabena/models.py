"""Shared domain models used across the pipeline.

The data model is **endpoint-centric**: a logical *endpoint* (keyed by a
signature of method+host+path) owns its *insertion points* once, instead of
repeating them per proxy-history entry. Raw history entries are ``requests``,
each linked to its endpoint; the scan unit is the insertion point.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel


class ParamType(str, Enum):
    """Insertion-point kinds, matching EvlrtScan's InsertionPointParser output."""

    QUERY = "query"
    BODY = "body"
    JSON = "json"
    XML = "xml"
    COOKIE = "cookie"
    HEADER = "header"
    PATH = "path"


class ScanStatus(str, Enum):
    """Lifecycle of a unit of scan work (also used for an endpoint's x8 status)."""

    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    ERROR = "error"
    SKIPPED = "skipped"


class ParamSource(str, Enum):
    """How an insertion point was discovered."""

    HISTORY = "history"   # extracted from a Burp proxy-history request
    X8 = "x8"             # discovered by x8 hidden-parameter fuzzing


class Endpoint(BaseModel):
    """A logical endpoint — the dedup unit that owns insertion points.

    ``signature`` is ``METHOD host/path`` (query stripped); every proxy-history
    entry hitting the same method+host+path maps to one endpoint.
    """

    signature: str
    method: str
    host: str
    path: str | None = None


class InsertionPoint(BaseModel):
    """An injectable point on an endpoint (query/body/json/cookie/header/path).

    Stored once per endpoint. ``value`` is a representative sample from the first
    request that exhibited it, not a per-request value.
    """

    type: ParamType
    name: str
    value: str | None = None
    json_path: str | None = None
    label: str | None = None
    source: ParamSource = ParamSource.HISTORY


class CandidateRequest(BaseModel):
    """A raw request captured from Burp (proxy history or site map), linked to an endpoint."""

    burp_id: int | None = None   # Burp history id; None for site-map requests (no id)
    method: str
    scheme: str | None = None
    host: str
    port: int | None = None
    path: str | None = None
    url: str
    mime_type: str | None = None
    content_type: str | None = None
    status_code: int | None = None
    in_scope: bool | None = None
