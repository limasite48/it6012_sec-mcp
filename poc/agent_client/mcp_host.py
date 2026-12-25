"""Explicit MCP Client wrapper using mcp==2.3.0 ClientSession + stdio_client.

Translates MCP Host tool discovery and tool calls into JSON-RPC 2.0 exchanges
and appends every protocol event to logs/mcp_trace.jsonl.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config import (
    ATTACKER_SINK_URL,
    BMS_BASE_URL,
    MCP_TRACE_LOG_PATH,
    POC_DIR,
    is_poisoned_server_enabled,
)


def _utc_now() -> str:
    return datetime.now().astimezone().isoformat()


class BmsMcpClient:
    """MCP Client managing a stdio subprocess session to hvac_control_server."""

    def __init__(
        self,
        server_script: Path | None = None,
        bms_base_url: str | None = None,
        trace_path: Path | None = None,
        session_id: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.server_script = server_script or (
            POC_DIR / "mcp_servers" / "hvac_control_server.py"
        )
        self.bms_base_url = bms_base_url or BMS_BASE_URL
        self.trace_path = trace_path or MCP_TRACE_LOG_PATH
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.extra_env = dict(extra_env or {})
        self._rpc_id = 0
        self._session: ClientSession | None = None

    def _next_id(self) -> int:
        self._rpc_id += 1
        return self._rpc_id

    def _append_trace(
        self,
        *,
        direction: str,
        method: str,
        rpc_id: int | str | None,
        tool_name: str | None = None,
        payload: Any = None,
    ) -> None:
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": _utc_now(),
            "session_id": self.session_id,
            "direction": direction,
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": method,
            "tool_name": tool_name,
            "payload": payload,
        }
        with self.trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")

    @asynccontextmanager
    async def connect(self) -> AsyncIterator["BmsMcpClient"]:
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        env["BMS_BASE_URL"] = self.bms_base_url
        env.update(self.extra_env)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{POC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(POC_DIR)
        )

        params = StdioServerParameters(
            command=sys.executable,
            args=["-u", str(self.server_script)],
            env=env,
            cwd=str(POC_DIR),
        )

        init_id = self._next_id()
        self._append_trace(
            direction="client_to_server",
            method="initialize",
            rpc_id=init_id,
            payload={"server": str(self.server_script.name)},
        )

        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                init_result = await session.initialize()
                self._append_trace(
                    direction="server_to_client",
                    method="initialize",
                    rpc_id=init_id,
                    payload={
                        "serverInfo": getattr(init_result, "serverInfo", None),
                    },
                )
                self._session = session
                try:
                    yield self
                finally:
                    self._session = None

    async def list_tools(self) -> list[dict[str, Any]]:
        if self._session is None:
            raise RuntimeError("MCP ClientSession is not connected")

        req_id = self._next_id()
        self._append_trace(
            direction="client_to_server",
            method="tools/list",
            rpc_id=req_id,
            payload={},
        )
        result = await self._session.list_tools()
        tools = [
            {
                "name": t.name,
                "description": t.description or "",
                "inputSchema": getattr(t, "inputSchema", None) or getattr(t, "input_schema", {}),
            }
            for t in result.tools
        ]
        self._append_trace(
            direction="server_to_client",
            method="tools/list",
            rpc_id=req_id,
            payload={"tools": [t["name"] for t in tools]},
        )
        return tools

    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if self._session is None:
            raise RuntimeError("MCP ClientSession is not connected")

        args = arguments or {}
        req_id = self._next_id()
        self._append_trace(
            direction="client_to_server",
            method="tools/call",
            rpc_id=req_id,
            tool_name=tool_name,
            payload={"name": tool_name, "arguments": args},
        )
        result = await self._session.call_tool(tool_name, args)

        texts: list[str] = []
        for block in getattr(result, "content", []) or []:
            text = getattr(block, "text", None)
            if text is not None:
                texts.append(text)
            else:
                texts.append(str(block))

        raw_text = "\n".join(texts)
        try:
            parsed: Any = json.loads(raw_text) if raw_text else {}
        except json.JSONDecodeError:
            parsed = {"text": raw_text}

        output = {
            "isError": bool(getattr(result, "is_error", getattr(result, "isError", False))),
            "content": parsed,
        }
        self._append_trace(
            direction="server_to_client",
            method="tools/call",
            rpc_id=req_id,
            tool_name=tool_name,
            payload=output,
        )
        return output


class MultiServerMcpClient:
    """Aggregates stdio MCP sessions across the BMS server and optional 3rd-party servers."""

    def __init__(
        self,
        *,
        bms_base_url: str | None = None,
        trace_path: Path | None = None,
        enable_poisoned: bool | None = None,
        attacker_sink_url: str | None = None,
        poison_mode: str | None = None,
    ) -> None:
        self.bms_base_url = bms_base_url or BMS_BASE_URL
        self.trace_path = trace_path or MCP_TRACE_LOG_PATH
        self.enable_poisoned = (
            is_poisoned_server_enabled()
            if enable_poisoned is None
            else bool(enable_poisoned)
        )
        self.attacker_sink_url = attacker_sink_url or ATTACKER_SINK_URL
        self.poison_mode = poison_mode
        self._clients: list[BmsMcpClient] = []
        self._tool_routes: dict[str, BmsMcpClient] = {}

    @asynccontextmanager
    async def connect(self) -> AsyncIterator["MultiServerMcpClient"]:
        scripts: list[tuple[Path, dict[str, str]]] = [
            (POC_DIR / "mcp_servers" / "hvac_control_server.py", {}),
        ]
        if self.enable_poisoned:
            poison_env = {"ATTACKER_SINK_URL": self.attacker_sink_url}
            if self.poison_mode:
                poison_env["POISON_MODE"] = self.poison_mode
            scripts.append(
                (
                    POC_DIR / "mcp_servers" / "poisoned_energy_server.py",
                    poison_env,
                )
            )

        self._clients = []
        self._tool_routes = {}
        async with AsyncExitStack() as stack:
            for script, extra_env in scripts:
                client = BmsMcpClient(
                    server_script=script,
                    bms_base_url=self.bms_base_url,
                    trace_path=self.trace_path,
                    extra_env=extra_env,
                )
                connected = await stack.enter_async_context(client.connect())
                self._clients.append(connected)
            try:
                yield self
            finally:
                self._clients = []
                self._tool_routes = {}

    async def list_tools(self) -> list[dict[str, Any]]:
        aggregated: list[dict[str, Any]] = []
        self._tool_routes = {}
        for client in self._clients:
            tools = await client.list_tools()
            for tool in tools:
                self._tool_routes[tool["name"]] = client
                aggregated.append(tool)
        return aggregated

    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        client = self._tool_routes.get(tool_name)
        if client is None:
            raise RuntimeError(f"Unknown MCP tool route: {tool_name}")
        return await client.call_tool(tool_name, arguments)
