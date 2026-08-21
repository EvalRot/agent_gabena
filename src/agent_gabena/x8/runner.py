"""x8 subprocess runner: build the command, run it, parse discovered params.

x8 (https://github.com/Sh1Yo/x8) is an external hidden-parameter fuzzer. We shell
out to it once per endpoint via an asyncio subprocess, forwarding the endpoint's
real request headers/body (fetched over MCP) so authenticated targets work.

NOTE: x8's exact CLI flags and JSON shape vary by version. The command is built
from config (``binary``/``wordlist``/``extra_args``) and the JSON parser is
defensive; adjust :func:`parse_x8_output` / :meth:`X8Runner._build_command` if
your x8 version differs.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
from dataclasses import dataclass, field
from typing import Any

from ..models import InsertionPoint, ParamSource, ParamType


def _parse_raw_request(request_raw_b64: str) -> dict[str, Any]:
    """Decode base64 raw request bytes into {request_headers, request_body}.

    Mirrors the shape ``proxy_history_get`` returned before, so ``_build_command``
    is unchanged: ``request_headers`` is a list of ``{name, value}`` (the request
    line is skipped) and ``request_body`` is ``{"content": <str>}``.
    """
    raw = base64.b64decode(request_raw_b64)
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head, _, body = raw.partition(sep)
    lines = head.decode("latin-1", errors="replace").split("\n")
    headers: list[dict[str, str]] = []
    for line in lines[1:]:  # skip the request line
        line = line.rstrip("\r")
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers.append({"name": name.strip(), "value": value.strip()})
    return {
        "request_headers": headers,
        "request_body": {"content": body.decode("utf-8", errors="replace")},
    }


@dataclass
class X8Target:
    """One endpoint to fuzz with x8."""

    endpoint_id: int
    burp_id: int | None    # representative request's Burp id (reference only; None for site map)
    method: str
    url: str
    param_type: ParamType  # query for GET-like, body otherwise
    request_raw: str | None = None  # base64 raw request bytes (source of headers/body for x8)


@dataclass
class X8Result:
    """Outcome of one x8 run. ``error`` set means the endpoint was not scanned."""

    endpoint_id: int
    found: list[InsertionPoint] = field(default_factory=list)
    error: str | None = None


def parse_x8_output(text: str, param_type: ParamType) -> list[InsertionPoint]:
    """Parse x8 JSON output into insertion points (deduped, tagged source=x8)."""
    data = _load_json_lenient(text)
    if data is None:
        return []
    entries = data if isinstance(data, list) else [data]

    seen: set[str] = set()
    points: list[InsertionPoint] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        found = entry.get("found_params") or entry.get("params") or []
        if isinstance(found, dict):
            found = list(found.values())
        for p in found:
            if isinstance(p, dict):
                name = p.get("name") or p.get("param") or p.get("key")
                value = p.get("value")
            else:
                name, value = str(p), None
            if not name or name in seen:
                continue
            seen.add(name)
            points.append(
                InsertionPoint(
                    type=param_type,
                    name=name,
                    value=value,
                    source=ParamSource.X8,
                    label=f"x8 {param_type.value} {name}",
                )
            )
    return points


def _load_json_lenient(text: str) -> Any:
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # x8 may interleave progress lines with the JSON; try a JSON-looking line.
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith(("[", "{")):
                with contextlib.suppress(json.JSONDecodeError):
                    return json.loads(line)
    return None


def _kill(proc: asyncio.subprocess.Process) -> None:
    with contextlib.suppress(ProcessLookupError):
        proc.kill()


class X8Runner:
    """Runs x8 for a single :class:`X8Target`. Instances are awaitable-callable."""

    def __init__(self, config: Any, client: Any) -> None:
        self._cfg = config.x8
        self._client = client

    async def __call__(self, target: X8Target) -> X8Result:
        return await self.run(target)

    async def run(self, target: X8Target) -> X8Result:
        # Replay the representative request's real headers/cookies/body from the raw
        # bytes stored at collect time (project-independent; works for site-map
        # endpoints too, which have no Burp id).
        if not target.request_raw:
            return X8Result(target.endpoint_id, error="no stored request bytes (re-run collect)")
        try:
            full = _parse_raw_request(target.request_raw)
        except Exception as exc:  # malformed raw -> report, don't crash the run
            return X8Result(target.endpoint_id, error=f"parse request failed: {exc}")

        cmd = self._build_command(target, full)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return X8Result(target.endpoint_id, error=f"x8 binary not found: {cmd[0]!r}")

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self._cfg.timeout
            )
        except asyncio.TimeoutError:
            _kill(proc)
            with contextlib.suppress(Exception):
                await proc.wait()
            return X8Result(target.endpoint_id, error="x8 timed out")
        except asyncio.CancelledError:
            # Graceful shutdown: kill the child, reap it, then propagate.
            _kill(proc)
            with contextlib.suppress(Exception):
                await proc.wait()
            raise

        if proc.returncode != 0:
            msg = stderr.decode(errors="replace").strip()[:200]
            return X8Result(target.endpoint_id, error=f"x8 exit {proc.returncode}: {msg}")

        found = parse_x8_output(stdout.decode(errors="replace"), target.param_type)
        return X8Result(target.endpoint_id, found)

    def _build_command(self, target: X8Target, full: dict[str, Any]) -> list[str]:
        cfg = self._cfg
        cmd = [cfg.binary, "-u", target.url, "-X", target.method]
        for h in full.get("request_headers", []) or []:
            name = (h.get("name") or "").strip()
            if not name or name.lower() in ("host", "content-length"):
                continue
            cmd += ["-H", f"{name}: {h.get('value', '')}"]
        if target.param_type is ParamType.BODY:
            body = (full.get("request_body") or {}).get("content", "")
            if body:
                cmd += ["-b", body]
        if cfg.wordlist:
            cmd += ["-w", cfg.wordlist]
        cmd += ["--output-format", "json"]
        cmd += list(cfg.extra_args)
        return cmd
