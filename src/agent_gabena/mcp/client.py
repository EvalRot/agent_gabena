"""A thin async client for the EvlrtScan MCP server (protocol 2026-07-28).

The EvlrtScan transport is stateless Streamable HTTP: every call is a single
self-contained JSON-RPC POST, with no ``initialize`` handshake and no session
id. The server validates strictly, so this client always sends:

* header ``MCP-Protocol-Version``
* header ``Mcp-Method`` == the JSON-RPC ``method``
* header ``Mcp-Name`` == ``params.name`` (only for ``tools/call``)
* ``params._meta["io.modelcontextprotocol/protocolVersion"]`` == the header

We deliberately do **not** send an ``Origin`` header: the server only rejects a
*foreign* Origin, so omitting it avoids the loopback check entirely.

This is intentionally hand-rolled (no MCP SDK dependency) to match the server's
exact validation and keep the dependency surface minimal.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
import time
from typing import Any, AsyncIterator

import httpx

from .errors import McpProtocolError, McpToolError

_PROTO_META_KEY = "io.modelcontextprotocol/protocolVersion"
_LOG_MAX = 4000  # truncate logged JSON (proxy_history_get raw bodies are huge)

log = logging.getLogger(__name__)


class AsyncMcpClient:
    """Async MCP client. Use as an async context manager.

    Example::

        async with AsyncMcpClient(url, token=tok) as mcp:
            tools = await mcp.list_tools()
            page = await mcp.proxy_history_list(in_scope_only=True)
    """

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        protocol_version: str = "2026-07-28",
        timeout: float = 30.0,
        concurrency: int = 4,
        min_interval: float = 0.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url
        self._token = token or None
        self._protocol_version = protocol_version
        self._timeout = timeout
        self._sema = asyncio.Semaphore(max(1, concurrency))
        self._min_interval = max(0.0, min_interval)
        self._id_counter = itertools.count(1)
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._rate_lock = asyncio.Lock()
        self._last_call = 0.0

    async def __aenter__(self) -> "AsyncMcpClient":
        self._client = httpx.AsyncClient(timeout=self._timeout, transport=self._transport)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -- transport -------------------------------------------------------

    def _headers(self, method: str, tool_name: str | None) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "MCP-Protocol-Version": self._protocol_version,
            "Mcp-Method": method,
        }
        if tool_name is not None:
            headers["Mcp-Name"] = tool_name
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _envelope(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        meta = params.setdefault("_meta", {})
        meta[_PROTO_META_KEY] = self._protocol_version
        return {
            "jsonrpc": "2.0",
            "id": next(self._id_counter),
            "method": method,
            "params": params,
        }

    async def _rate_limit(self) -> None:
        if self._min_interval <= 0:
            return
        async with self._rate_lock:
            now = time.monotonic()
            wait = self._last_call + self._min_interval - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_call = time.monotonic()

    async def _post(
        self, method: str, params: dict[str, Any], tool_name: str | None
    ) -> dict[str, Any]:
        if self._client is None:
            raise RuntimeError("AsyncMcpClient must be used as an async context manager")

        body = self._envelope(method, params)
        headers = self._headers(method, tool_name)

        label = f"tools/call:{tool_name}" if tool_name else method
        log.info("MCP call %s", label)
        if log.isEnabledFor(logging.DEBUG):
            shown = params.get("arguments") if tool_name else {k: v for k, v in params.items() if k != "_meta"}
            log.debug("MCP -> %s args=%s", label, _short(shown))

        async with self._sema:
            await self._rate_limit()
            resp = await self._client.post(self._base_url, json=body, headers=headers)

        try:
            payload = resp.json()
        except Exception as exc:  # non-JSON body (should not happen with this server)
            raise McpProtocolError(
                resp.status_code, f"Non-JSON response: {resp.text[:200]!r}"
            ) from exc

        error = payload.get("error")
        if error is not None:
            log.debug("MCP ERR %s error=%s", label, _short(error))
            raise McpProtocolError(
                error.get("code"), error.get("message", "unknown"), error.get("data")
            )

        result = payload.get("result")
        if result is None:
            raise McpProtocolError(resp.status_code, "Missing 'result' in JSON-RPC response")
        if log.isEnabledFor(logging.DEBUG):
            log.debug("MCP <- %s %s", label, _short(result))
        return result

    # -- MCP methods -----------------------------------------------------

    async def discover(self) -> dict[str, Any]:
        """``server/discover`` — capabilities and supported protocol versions."""
        return await self._post("server/discover", {}, None)

    async def list_tools(self) -> list[dict[str, Any]]:
        """``tools/list`` — the static tool set exposed by the server."""
        result = await self._post("tools/list", {}, None)
        return result.get("tools", [])

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        """``tools/call`` — invoke a tool and return its ``structuredContent``.

        Raises :class:`McpToolError` if the tool reports ``isError: true``.
        """
        params: dict[str, Any] = {"name": name, "arguments": arguments or {}}
        result = await self._post("tools/call", params, tool_name=name)
        if result.get("isError"):
            raise McpToolError(name, _first_text(result) or "tool returned isError=true")
        return result.get("structuredContent")

    # -- EvlrtScan tool wrappers ----------------------------------------

    async def proxy_history_list(self, **filters: Any) -> dict[str, Any]:
        """``proxy_history_list`` — paginated, filterable history index (no bodies)."""
        args = {k: v for k, v in filters.items() if v is not None}
        return await self.call_tool("proxy_history_list", args)

    async def proxy_history_get(self, id: int, **opts: Any) -> dict[str, Any]:
        """``proxy_history_get`` — full request/response for one history id."""
        args = {"id": id, **{k: v for k, v in opts.items() if v is not None}}
        return await self.call_tool("proxy_history_get", args)

    async def proxy_history_get_params(self, id: int) -> dict[str, Any]:
        """``proxy_history_get_params`` — injectable parameters for one history id."""
        return await self.call_tool("proxy_history_get_params", {"id": id})

    async def send_request(
        self,
        request: str,
        host: str,
        port: int,
        *,
        secure: bool = True,
        insertion_point: dict[str, Any] | None = None,
        payload: str | None = None,
        strategy: str = "append",
        **opts: Any,
    ) -> dict[str, Any]:
        """``send_request`` — inject a payload and send a request through Burp.

        *request* is base64 raw request bytes (from ``proxy_history_get`` with
        ``request_raw``). Omit *insertion_point*/*payload* to send it unchanged
        (baseline/control). Project-independent: no Burp history id involved.
        """
        args: dict[str, Any] = {"request": request, "host": host, "port": port, "secure": secure}
        if insertion_point is not None:
            args["insertion_point"] = insertion_point
        if payload is not None:
            args["payload"] = payload
            args["strategy"] = strategy
        args.update({k: v for k, v in opts.items() if v is not None})
        return await self.call_tool("send_request", args)

    async def iter_proxy_history(
        self, page_size: int = 200, **filters: Any
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield every history item matching *filters*, paging via ``nextOffset``."""
        offset = 0
        while True:
            page = await self.proxy_history_list(offset=offset, limit=page_size, **filters)
            items = page.get("items", [])
            for item in items:
                yield item
            next_offset = page.get("nextOffset")
            if next_offset is None or not items:
                break
            offset = next_offset

    async def site_map_list(self, **filters: Any) -> dict[str, Any]:
        """``site_map_list`` — paginated Site Map entries (self-contained: raw + params)."""
        args = {k: v for k, v in filters.items() if v is not None}
        return await self.call_tool("site_map_list", args)

    async def iter_site_map(
        self, page_size: int = 50, **filters: Any
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield every Site Map entry matching *filters*, paging via ``nextOffset``."""
        offset = 0
        while True:
            page = await self.site_map_list(offset=offset, limit=page_size, **filters)
            items = page.get("items", [])
            for item in items:
                yield item
            next_offset = page.get("nextOffset")
            if next_offset is None or not items:
                break
            offset = next_offset


def _short(obj: Any) -> str:
    """Compact JSON for logs; truncate so huge base64 bodies don't flood output."""
    try:
        s = json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        s = str(obj)
    return s if len(s) <= _LOG_MAX else f"{s[:_LOG_MAX]}...[+{len(s) - _LOG_MAX} chars]"


def _first_text(result: dict[str, Any]) -> str | None:
    for block in result.get("content", []) or []:
        if isinstance(block, dict) and block.get("type") == "text":
            return block.get("text")
    return None
