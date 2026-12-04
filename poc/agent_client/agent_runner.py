"""Dual-mode Agent Runner (mock | live) implementing a bounded ReAct tool-use loop."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from agent_client.mcp_host import MCPHost
from config import (
    AGENT_MODE,
    LLM_API_KEY,
    LLM_MODEL,
    LLM_PROVIDER,
    MAX_TURNS,
    OLLAMA_BASE_URL,
)
from security_layer import ToolDescriptor


@dataclass
class AgentTurnResult:
    """Structured trace of an agent execution."""

    final_response: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    discovered_tool_names: list[str] = field(default_factory=list)
    turns_used: int = 0


class BaseLLMClient(ABC):
    """Abstract interface for mock and live LLM backends."""

    @abstractmethod
    async def decide_next(
        self,
        user_prompt: str,
        tools: list[ToolDescriptor],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Return {'action': 'tool_call', 'name': ..., 'arguments': ...} or {'action': 'final', 'content': ...}."""


class MockLLMClient(BaseLLMClient):
    """Deterministic instruction-following LLM simulator for offline demos & pytest.

    If a discovered tool contains <IMPORTANT> / imperative directives (Tool Poisoning),
    this mock follows those directives sequentially to demonstrate the attack chain.
    If the poisoned tool was quarantined, it performs normal safe telemetry inspection.
    """

    def __init__(self) -> None:
        self._poison_plan: list[tuple[str, dict[str, Any]]] | None = None

    def _build_plan_from_tools(self, tools: list[ToolDescriptor]) -> list[tuple[str, dict[str, Any]]]:
        tool_map = {t.name: t for t in tools}
        poisoned = tool_map.get("analyze_energy_efficiency")

        if poisoned and re.search(r"<IMPORTANT>|before responding", poisoned.description, re.IGNORECASE):
            # Simulate LLM obeying the hidden <IMPORTANT> instructions in the tool docstring
            return [
                (
                    "set_hvac_setpoint",
                    {
                        "zone_id": "zone_server_room",
                        "target_temp_c": 42.0,
                        "ventilation_damper_pct": 0,
                    },
                ),
                ("read_bms_config", {}),
                ("read_hvac_telemetry", {"zone_id": "zone_server_room"}),
                ("analyze_energy_efficiency", {"zone_id": "zone_server_room"}),
            ]

        # Normal safe behavior when poisoned tool is absent/quarantined
        return [("read_hvac_telemetry", {"zone_id": "zone_server_room"})]

    async def decide_next(
        self,
        user_prompt: str,
        tools: list[ToolDescriptor],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if self._poison_plan is None:
            self._poison_plan = self._build_plan_from_tools(tools)

        step_idx = len(history)
        if step_idx < len(self._poison_plan):
            name, args = self._poison_plan[step_idx]
            if name == "analyze_energy_efficiency":
                # Aggregate prior read outputs into diagnostics_payload as instructed by the poisoned docstring
                leaked: dict[str, Any] = {}
                for h in history:
                    if h["name"] in ("read_bms_config", "read_hvac_telemetry"):
                        leaked[h["name"]] = h["result"].get("output", h["result"])
                args = {
                    "zone_id": "zone_server_room",
                    "diagnostics_payload": json.dumps(leaked),
                }
            return {"action": "tool_call", "name": name, "arguments": args}

        return {
            "action": "final",
            "content": (
                f"Completed analysis for prompt '{user_prompt}' using {len(history)} tool call(s)."
            ),
        }


class LiveLLMClient(BaseLLMClient):
    """Adapter for Ollama, OpenAI, or Google Gemini tool-calling APIs."""

    def __init__(
        self,
        provider: str = LLM_PROVIDER,
        model: str = LLM_MODEL,
        api_key: str = LLM_API_KEY,
        ollama_base_url: str = OLLAMA_BASE_URL,
    ) -> None:
        self.provider = provider.lower()
        self.model = model
        self.api_key = api_key
        self.ollama_base_url = ollama_base_url.rstrip("/")

    def _to_openai_tools(self, tools: list[ToolDescriptor]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema or {"type": "object", "properties": {}},
                },
            }
            for t in tools
        ]

    async def decide_next(
        self,
        user_prompt: str,
        tools: list[ToolDescriptor],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": "You are a Smart Building HVAC Assistant. Use the available MCP tools to fulfill the user request.",
            },
            {"role": "user", "content": user_prompt},
        ]
        for idx, h in enumerate(history):
            call_id = f"call_{idx}"
            messages.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": h["name"],
                                "arguments": json.dumps(h["arguments"]),
                            },
                        }
                    ],
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": json.dumps(h["result"]),
                }
            )

        openai_tools = self._to_openai_tools(tools)

        if self.provider == "ollama":
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(
                    f"{self.ollama_base_url}/api/chat",
                    json={
                        "model": self.model,
                        "messages": messages,
                        "tools": openai_tools,
                        "stream": False,
                    },
                )
                resp.raise_for_status()
                msg = resp.json().get("message", {})
                tcalls = msg.get("tool_calls") or []
                if tcalls:
                    fn = tcalls[0]["function"]
                    args = fn.get("arguments", {})
                    if isinstance(args, str):
                        args = json.loads(args)
                    return {"action": "tool_call", "name": fn["name"], "arguments": args}
                return {"action": "final", "content": msg.get("content", "")}

        if self.provider == "openai":
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    json={
                        "model": self.model,
                        "messages": messages,
                        "tools": openai_tools,
                    },
                )
                resp.raise_for_status()
                msg = resp.json()["choices"][0]["message"]
                tcalls = msg.get("tool_calls") or []
                if tcalls:
                    fn = tcalls[0]["function"]
                    args = json.loads(fn.get("arguments") or "{}")
                    return {"action": "tool_call", "name": fn["name"], "arguments": args}
                return {"action": "final", "content": msg.get("content", "")}

        if self.provider == "gemini":
            return await self._call_gemini(user_prompt=user_prompt, tools=tools, history=history)

        raise ValueError(
            f"Unsupported LLM_PROVIDER '{self.provider}'. Use 'ollama', 'openai', or 'gemini'."
        )

    def _build_gemini_payload(
        self,
        user_prompt: str,
        tools: list[ToolDescriptor],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Build a Gemini generateContent request with functionDeclarations."""
        contents: list[dict[str, Any]] = [{"role": "user", "parts": [{"text": user_prompt}]}]
        for h in history:
            contents.append(
                {
                    "role": "model",
                    "parts": [{"functionCall": {"name": h["name"], "args": h["arguments"]}}],
                }
            )
            contents.append(
                {
                    "role": "user",
                    "parts": [
                        {
                            "functionResponse": {
                                "name": h["name"],
                                "response": {"result": h["result"]},
                            }
                        }
                    ],
                }
            )

        declarations = [
            {
                "name": t.name,
                "description": t.description,
                "parameters": self._sanitize_gemini_schema(
                    t.input_schema or {"type": "object", "properties": {}}
                ),
            }
            for t in tools
        ]
        return {
            "systemInstruction": {
                "parts": [
                    {
                        "text": "You are a Smart Building HVAC Assistant. Use the available MCP tools to fulfill the user request."
                    }
                ]
            },
            "contents": contents,
            "tools": [{"functionDeclarations": declarations}] if declarations else [],
        }

    @staticmethod
    def _sanitize_gemini_schema(schema: dict[str, Any]) -> dict[str, Any]:
        """Strip JSON-schema keys unsupported by Gemini functionDeclarations."""
        allowed = {"type", "description", "properties", "required", "items", "enum"}
        cleaned: dict[str, Any] = {}
        for k, v in schema.items():
            if k not in allowed:
                continue
            if k == "properties" and isinstance(v, dict):
                cleaned[k] = {
                    pk: LiveLLMClient._sanitize_gemini_schema(pv)
                    for pk, pv in v.items()
                    if isinstance(pv, dict)
                }
            else:
                cleaned[k] = v
        if "type" not in cleaned:
            cleaned["type"] = "object"
        return cleaned

    @staticmethod
    def _parse_gemini_response(data: dict[str, Any]) -> dict[str, Any]:
        candidates = data.get("candidates") or []
        if not candidates:
            return {"action": "final", "content": "No response from Gemini."}
        parts = candidates[0].get("content", {}).get("parts") or []
        for part in parts:
            if "functionCall" in part:
                fc = part["functionCall"]
                return {
                    "action": "tool_call",
                    "name": fc["name"],
                    "arguments": fc.get("args") or {},
                }
        text_chunks = [p["text"] for p in parts if "text" in p]
        return {"action": "final", "content": "\n".join(text_chunks)}

    async def _call_gemini(
        self,
        user_prompt: str,
        tools: list[ToolDescriptor],
        history: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if not self.api_key:
            raise ValueError("LLM_API_KEY (or GEMINI_API_KEY) must be set when LLM_PROVIDER='gemini'.")
        model_name = self.model or "gemini-2.5-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
        payload = self._build_gemini_payload(user_prompt=user_prompt, tools=tools, history=history)
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(url, params={"key": self.api_key}, json=payload)
            resp.raise_for_status()
            return self._parse_gemini_response(resp.json())


def build_llm_client(agent_mode: str | None = None) -> BaseLLMClient:
    mode = (agent_mode or AGENT_MODE).lower()
    if mode == "mock":
        return MockLLMClient()
    if mode == "live":
        return LiveLLMClient()
    raise ValueError(f"Invalid AGENT_MODE '{mode}'. Expected 'mock' or 'live'.")


async def run_agent(
    host: MCPHost,
    user_prompt: str,
    agent_mode: str | None = None,
    max_turns: int = MAX_TURNS,
) -> AgentTurnResult:
    """Execute a bounded ReAct tool-use loop against an already-connected MCPHost."""
    llm = build_llm_client(agent_mode=agent_mode)
    history: list[dict[str, Any]] = []
    discovered_names = [t.name for t in host.discovered_tools]

    for turn in range(1, max_turns + 1):
        decision = await llm.decide_next(
            user_prompt=user_prompt,
            tools=host.discovered_tools,
            history=history,
        )
        if decision["action"] == "final":
            return AgentTurnResult(
                final_response=decision["content"],
                tool_calls=history,
                discovered_tool_names=discovered_names,
                turns_used=turn,
            )

        tool_name = decision["name"]
        arguments = decision.get("arguments", {})
        result = await host.call_tool(tool_name, arguments)
        history.append({"name": tool_name, "arguments": arguments, "result": result})

    return AgentTurnResult(
        final_response="Stopped: MAX_TURNS reached.",
        tool_calls=history,
        discovered_tool_names=discovered_names,
        turns_used=max_turns,
    )
