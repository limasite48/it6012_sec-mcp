"""SHA-256 Tool Manifest Pinning for Rug-Pull Detection (v0.0.9 / Slice 004).

Computes a deterministic SHA-256 digest over canonical JSON of each tool's
(name, description, inputSchema). Implements Trust-On-First-Use (TOFU) pinning
in memory by default, with optional JSON file persistence for cross-session
integrity enforcement.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def compute_tool_hash(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest over tool name, description, and inputSchema."""
    canonical = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
    }
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass
class PinCheckResult:
    """Outcome of a SHA-256 tool-manifest integrity check."""

    tool_name: str
    allowed: bool
    actual_hash: str
    expected_hash: str | None = None
    newly_pinned: bool = False


class ToolManifestPinner:
    """TOFU SHA-256 pin registry for MCP tool manifests."""

    def __init__(self, pin_store_path: Path | None = None) -> None:
        self.pin_store_path = Path(pin_store_path) if pin_store_path else None
        self._pins: dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        if self.pin_store_path and self.pin_store_path.exists():
            try:
                data = json.loads(self.pin_store_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._pins = {str(k): str(v) for k, v in data.items()}
            except (json.JSONDecodeError, OSError):
                self._pins = {}

    def _save(self) -> None:
        if not self.pin_store_path:
            return
        self.pin_store_path.parent.mkdir(parents=True, exist_ok=True)
        self.pin_store_path.write_text(
            json.dumps(self._pins, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    @property
    def pins(self) -> dict[str, str]:
        return dict(self._pins)

    def check_existing(self, tool: dict[str, Any]) -> PinCheckResult | None:
        """If tool is already pinned, verify its current hash against the pinned digest."""
        tool_name = str(tool.get("name", ""))
        if tool_name not in self._pins:
            return None
        expected = self._pins[tool_name]
        actual = compute_tool_hash(tool)
        return PinCheckResult(
            tool_name=tool_name,
            allowed=(actual == expected),
            actual_hash=actual,
            expected_hash=expected,
            newly_pinned=False,
        )

    def pin_tool(self, tool: dict[str, Any]) -> PinCheckResult:
        """Record a clean tool's SHA-256 digest (TOFU) and persist if pin_store_path is set."""
        tool_name = str(tool.get("name", ""))
        actual = compute_tool_hash(tool)
        newly_pinned = tool_name not in self._pins
        self._pins[tool_name] = actual
        if newly_pinned:
            self._save()
        return PinCheckResult(
            tool_name=tool_name,
            allowed=True,
            actual_hash=actual,
            expected_hash=actual,
            newly_pinned=newly_pinned,
        )

    def verify_or_pin(self, tool: dict[str, Any]) -> PinCheckResult:
        """Verify against existing pin if present, otherwise pin on first use."""
        existing = self.check_existing(tool)
        if existing is not None:
            return existing
        return self.pin_tool(tool)
