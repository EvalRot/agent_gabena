"""Tests for the thin MCP client: exact protocol framing + result/error parsing.

Uses httpx.MockTransport so no Burp/server is required.
"""

from __future__ import annotations

import json

import httpx
import pytest

from agent_gabena.mcp import AsyncMcpClient, McpProtocolError, McpToolError

PROTO = "2026-07-28"
META_KEY = "io.modelcontextprotocol/protocolVersion"
SERVER_META = {"io.modelcontextprotocol/serverInfo": {"name": "EvlrtScan MCP", "version": "1.0.0"}}


def _handler(captured: list):
    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        captured.append((request, body))
        rid = body.get("id")
        method = body["method"]

        if method == "server/discover":
            return httpx.Response(200, json={
                "jsonrpc": "2.0", "id": rid,
                "result": {"resultType": "complete", "supportedVersions": [PROTO],
                           "capabilities": {"tools": {}}, "_meta": SERVER_META},
            })
        if method == "tools/list":
            return httpx.Response(200, json={
                "jsonrpc": "2.0", "id": rid,
                "result": {"tools": [{"name": "proxy_history_list", "title": "List Proxy History"}],
                           "_meta": SERVER_META},
            })
        if method == "tools/call":
            name = body["params"]["name"]
            args = body["params"].get("arguments", {})
            if name == "boom":
                return httpx.Response(200, json={
                    "jsonrpc": "2.0", "id": rid,
                    "result": {"content": [{"type": "text", "text": "kaboom"}], "isError": True},
                })
            if name == "rpcerror":
                return httpx.Response(400, json={
                    "jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602, "message": "bad params"},
                })
            return httpx.Response(200, json={
                "jsonrpc": "2.0", "id": rid,
                "result": {"content": [{"type": "text", "text": "{}"}],
                           "structuredContent": {"echo": args}, "isError": False},
            })
        return httpx.Response(404, json={
            "jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "no method"},
        })

    return handle


def _client(captured: list) -> AsyncMcpClient:
    return AsyncMcpClient(
        "http://127.0.0.1:9876/mcp",
        protocol_version=PROTO,
        transport=httpx.MockTransport(_handler(captured)),
    )


async def test_tools_call_sends_strict_protocol():
    captured: list = []
    async with _client(captured) as client:
        result = await client.proxy_history_list(in_scope_only=True)

    assert result == {"echo": {"in_scope_only": True}}
    request, body = captured[-1]
    # Headers the server validates strictly.
    assert request.headers["MCP-Protocol-Version"] == PROTO
    assert request.headers["Mcp-Method"] == "tools/call"
    assert request.headers["Mcp-Name"] == "proxy_history_list"
    # Body coherence.
    assert body["method"] == "tools/call"
    assert body["params"]["name"] == "proxy_history_list"
    assert body["params"]["_meta"][META_KEY] == PROTO
    assert body["params"]["arguments"] == {"in_scope_only": True}


async def test_discover_and_list_omit_mcp_name():
    captured: list = []
    async with _client(captured) as client:
        info = await client.discover()
        tools = await client.list_tools()

    assert PROTO in info["supportedVersions"]
    assert tools[0]["name"] == "proxy_history_list"
    # server/discover and tools/list must not carry an Mcp-Name header.
    for request, body in captured:
        if body["method"] in ("server/discover", "tools/list"):
            assert "Mcp-Name" not in request.headers
            assert request.headers["Mcp-Method"] == body["method"]


async def test_tool_error_raises_mcp_tool_error():
    captured: list = []
    async with _client(captured) as client:
        with pytest.raises(McpToolError) as exc:
            await client.call_tool("boom")
    assert "kaboom" in str(exc.value)


async def test_jsonrpc_error_raises_protocol_error():
    captured: list = []
    async with _client(captured) as client:
        with pytest.raises(McpProtocolError) as exc:
            await client.call_tool("rpcerror")
    assert exc.value.code == -32602
