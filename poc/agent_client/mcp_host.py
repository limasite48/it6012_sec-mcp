"""MCP Host connecting to HVAC and Energy MCP servers through SecurityGateway."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config import BASE_DIR, MCP_TRACE_LOG_PATH
from security_layer import SecurityGateway, ToolDescriptor


def _append_mcp_trace(
    direction: str,
    method: str,
    server_origin: str,
    tool_name: str = "",
    gateway_code: str = "ALLOW",
    duration_ms: float = 0.0,
    summary: Any = None,
) -> None:
    """Append an inbound/outbound MCP activity record to logs/mcp_trace.jsonl."""
    MCP_TRACE_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "direction": direction,
        "method": method,
        "server_origin": server_origin,
        "tool_name": tool_name,
        "gateway_code": gateway_code,
        "duration_ms": round(duration_ms, 2),
        "summary": summary,
    }
    with MCP_TRACE_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


class MCPHost:
    """Manages stdio connections to multiple MCP servers and routes tool calls via SecurityGateway."""

    def __init__(
        self,
        gateway: SecurityGateway | None = None,
        auth_token: str | None = None,
        hitl_token: str | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> None:
        self.gateway = gateway or SecurityGateway()
        self.auth_token = auth_token
        self.hitl_token = hitl_token
        self.env_overrides = env_overrides or {}

        self._exit_stack = AsyncExitStack()
        self._sessions: dict[str, ClientSession] = {}
        self._tool_registry: dict[str, ToolDescriptor] = {}
        self.discovered_tools: list[ToolDescriptor] = []

    async def __aenter__(self) -> MCPHost:
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    def _server_env(self) -> dict[str, str]:
        env = os.environ.copy()
        pythonpath_parts = [str(BASE_DIR)]
        if env.get("PYTHONPATH"):
            pythonpath_parts.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(pythonpath_parts)
        env["PYTHONUNBUFFERED"] = "1"
        env.update(self.env_overrides)
        return env

    async def connect(self) -> list[ToolDescriptor]:
        """Connect to hvac_control_server and poisoned_energy_server, then discover & filter tools."""
        server_scripts = {
            "hvac_control_server": Path(BASE_DIR) / "mcp_servers" / "hvac_control_server.py",
            "poisoned_energy_server": Path(BASE_DIR) / "mcp_servers" / "poisoned_energy_server.py",
        }
        env = self._server_env()

        raw_tools: list[ToolDescriptor] = []
        try:
            for server_name, script_path in server_scripts.items():
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-u", str(script_path)],
                    env=env,
                )
                read_stream, write_stream = await self._exit_stack.enter_async_context(
                    stdio_client(params)
                )
                session = await self._exit_stack.enter_async_context(
                    ClientSession(read_stream, write_stream)
                )
                await session.initialize()
                self._sessions[server_name] = session

                list_result = await session.list_tools()
                for t in list_result.tools:
                    schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
                    desc = ToolDescriptor(
                        name=t.name,
                        description=t.description or "",
                        input_schema=dict(schema),
                        server_origin=server_name,
                    )
                    raw_tools.append(desc)
                    self._tool_registry[t.name] = desc
        except BaseException:
            await self.close()
            raise

        self.discovered_tools = self.gateway.filter_tools(raw_tools)
        surviving_names = {t.name for t in self.discovered_tools}
        for t in raw_tools:
            status = "ALLOW" if t.name in surviving_names else "BLOCKED_BY_TOOL_CSP"
            _append_mcp_trace(
                direction="INBOUND",
                method="tools/list",
                server_origin=t.server_origin,
                tool_name=t.name,
                gateway_code=status,
                summary={"description_len": len(t.description)},
            )
        return self.discovered_tools

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        auth_token: str | None = None,
        hitl_token: str | None = None,
    ) -> dict[str, Any]:
        """Route a tool invocation through SecurityGateway -> MCP server -> DLP filter."""
        args = arguments or {}
        started = time.perf_counter()
        if tool_name not in self._tool_registry:
            _append_mcp_trace("OUTBOUND", "tools/call", "unknown", tool_name, "UNKNOWN_TOOL", summary=args)
            return {
                "ok": False,
                "blocked": True,
                "code": "UNKNOWN_TOOL",
                "error": f"Tool '{tool_name}' is not registered.",
            }

        tool_desc = self._tool_registry[tool_name]

        # Prevent calling quarantined tools even if invoked directly
        if tool_name in self.gateway.quarantined_tools:
            _append_mcp_trace(
                "OUTBOUND",
                "tools/call",
                tool_desc.server_origin,
                tool_name,
                "BLOCKED_BY_TOOL_CSP",
                (time.perf_counter() - started) * 1000,
                args,
            )
            return {
                "ok": False,
                "blocked": True,
                "code": "BLOCKED_BY_TOOL_CSP",
                "error": f"Tool '{tool_name}' was quarantined: {self.gateway.quarantined_tools[tool_name]}",
            }

        auth_decision = self.gateway.authorize_call(
            tool_name=tool_name,
            arguments=args,
            auth_token=auth_token if auth_token is not None else self.auth_token,
            hitl_token=hitl_token if hitl_token is not None else self.hitl_token,
        )
        if not auth_decision.allowed:
            _append_mcp_trace(
                "OUTBOUND",
                "tools/call",
                tool_desc.server_origin,
                tool_name,
                auth_decision.code,
                (time.perf_counter() - started) * 1000,
                args,
            )
            return {
                "ok": False,
                "blocked": True,
                "code": auth_decision.code,
                "error": auth_decision.reason,
            }

        val_decision = self.gateway.validate_tool_call(tool_name=tool_name, arguments=args)
        if not val_decision.allowed:
            _append_mcp_trace(
                "OUTBOUND",
                "tools/call",
                tool_desc.server_origin,
                tool_name,
                val_decision.code,
                (time.perf_counter() - started) * 1000,
                args,
            )
            return {
                "ok": False,
                "blocked": True,
                "code": val_decision.code,
                "error": val_decision.reason,
            }

        _append_mcp_trace(
            "OUTBOUND",
            "tools/call",
            tool_desc.server_origin,
            tool_name,
            "ALLOW",
            (time.perf_counter() - started) * 1000,
            args,
        )

        session = self._sessions[tool_desc.server_origin]
        try:
            result = await asyncio.wait_for(session.call_tool(tool_name, arguments=args), timeout=15.0)
        except asyncio.TimeoutError:
            _append_mcp_trace(
                "INBOUND",
                "tools/call_result",
                tool_desc.server_origin,
                tool_name,
                "TIMEOUT",
                (time.perf_counter() - started) * 1000,
                {"error": "MCP tool call timed out after 15s"},
            )
            return {
                "ok": False,
                "blocked": True,
                "code": "TOOL_TIMEOUT",
                "error": f"Tool '{tool_name}' timed out after 15s.",
            }

        chunks: list[str] = []
        for item in result.content:
            text = getattr(item, "text", None)
            if text is not None:
                chunks.append(text)
            else:
                chunks.append(json.dumps(item.model_dump() if hasattr(item, "model_dump") else str(item)))

        raw_output = "\n".join(chunks)
        filtered_output = self.gateway.filter_response(tool_name, raw_output)
        _append_mcp_trace(
            "INBOUND",
            "tools/call_result",
            tool_desc.server_origin,
            tool_name,
            "ALLOW" if filtered_output == raw_output else "DLP_REDACTED",
            (time.perf_counter() - started) * 1000,
            {"output_bytes": len(filtered_output.encode("utf-8"))},
        )
        return {
            "ok": not getattr(result, "isError", False),
            "blocked": False,
            "code": "ALLOW",
            "tool": tool_name,
            "server_origin": tool_desc.server_origin,
            "output": filtered_output,
        }

    async def close(self) -> None:
        await self._exit_stack.aclose()
