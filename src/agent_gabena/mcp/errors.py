"""Exceptions raised by the MCP client."""

from __future__ import annotations

from typing import Any


class McpError(Exception):
    """Base class for all MCP client failures."""


class McpProtocolError(McpError):
    """A JSON-RPC or transport-level error returned by the MCP server.

    These come back as a JSON-RPC ``error`` object (e.g. bad protocol version,
    header/body mismatch, unknown method) and are generally not correctable by
    retrying the same request unchanged.
    """

    def __init__(self, code: Any, message: str, data: Any = None) -> None:
        super().__init__(f"MCP protocol error {code}: {message}")
        self.code = code
        self.message = message
        self.data = data


class McpToolError(McpError):
    """A tool executed but reported ``isError: true``.

    The server returns these as a normal result with an error text block, so the
    caller can read the message and self-correct (e.g. bad arguments, unknown id).
    """

    def __init__(self, tool: str, message: str) -> None:
        super().__init__(f"Tool '{tool}' error: {message}")
        self.tool = tool
        self.message = message
