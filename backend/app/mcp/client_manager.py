"""MCP client manager using the official mcp Python SDK (inprocess, stdio, streamable_http)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import Client, ClientSession, StdioServerParameters, stdio_client
from mcp.types import CallToolResult

from app.config import Settings
from app.logging_config import get_logger
from app.mcp.server import mcp_server

logger = get_logger("mcp_client")

_BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent


class MCPTransportError(RuntimeError):
    """Raised when communicating with the MCP server fails."""


class MCPClientManager:
    """Manages connections and tool calls to the MCP server via the official SDK."""

    @staticmethod
    def _extract_result_dict(result: CallToolResult) -> dict[str, Any]:
        """Extract structured JSON dict from an MCP CallToolResult."""
        if getattr(result, "is_error", False):
            err_texts = [
                getattr(block, "text", str(block)) for block in (result.content or [])
            ]
            raise MCPTransportError("; ".join(err_texts) or "MCP tool returned is_error=True")

        structured = getattr(result, "structured_content", None)
        if isinstance(structured, dict):
            # MCP wraps some scalar/dict returns under 'result' depending on SDK version
            if "result" in structured and len(structured) == 1 and isinstance(
                structured["result"], dict
            ):
                return structured["result"]
            return structured

        for block in result.content or []:
            text = getattr(block, "text", None)
            if isinstance(text, str) and text.strip():
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        return parsed
                    return {"value": parsed}
                except json.JSONDecodeError:
                    return {"text": text}

        return {}

    async def list_server_tools(self, settings: Settings) -> list[str]:
        """Connect to the configured MCP server and list exposed tool names."""
        timeout = settings.mcp_tool_timeout_seconds

        if settings.mcp_transport == "inprocess":
            async with Client(mcp_server, read_timeout_seconds=timeout) as client:
                tools_res = await asyncio.wait_for(client.list_tools(), timeout=timeout)
                return [tool.name for tool in tools_res.tools]

        if settings.mcp_transport == "streamable_http":
            if not settings.mcp_server_url:
                raise MCPTransportError(
                    "MCP_SERVER_URL must be set when MCP_TRANSPORT=streamable_http"
                )
            async with Client(settings.mcp_server_url, read_timeout_seconds=timeout) as client:
                tools_res = await asyncio.wait_for(client.list_tools(), timeout=timeout)
                return [tool.name for tool in tools_res.tools]

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "app.mcp.server"],
            cwd=str(_BACKEND_ROOT),
            env=os.environ.copy(),
        )
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await asyncio.wait_for(session.initialize(), timeout=timeout)
                tools_res = await asyncio.wait_for(session.list_tools(), timeout=timeout)
                return [tool.name for tool in tools_res.tools]

    async def call_tool(
        self,
        settings: Settings,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        """Invoke a registered MCP tool over the configured transport with timeout."""
        effective_timeout = min(timeout_seconds, settings.mcp_tool_timeout_seconds)

        if settings.mcp_transport == "inprocess":
            async with Client(mcp_server, read_timeout_seconds=effective_timeout) as client:
                result = await asyncio.wait_for(
                    client.call_tool(tool_name, arguments),
                    timeout=effective_timeout,
                )
                return self._extract_result_dict(result)

        if settings.mcp_transport == "streamable_http":
            if not settings.mcp_server_url:
                raise MCPTransportError(
                    "MCP_SERVER_URL must be set when MCP_TRANSPORT=streamable_http"
                )
            async with Client(
                settings.mcp_server_url, read_timeout_seconds=effective_timeout
            ) as client:
                result = await asyncio.wait_for(
                    client.call_tool(tool_name, arguments),
                    timeout=effective_timeout,
                )
                return self._extract_result_dict(result)

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "app.mcp.server"],
            cwd=str(_BACKEND_ROOT),
            env=os.environ.copy(),
        )
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await asyncio.wait_for(session.initialize(), timeout=effective_timeout)
                result = await asyncio.wait_for(
                    session.call_tool(tool_name, arguments),
                    timeout=effective_timeout,
                )
                return self._extract_result_dict(result)


_MCP_CLIENT_MANAGER = MCPClientManager()


def get_mcp_client_manager() -> MCPClientManager:
    """Return the shared MCPClientManager singleton."""
    return _MCP_CLIENT_MANAGER
