"""Target adapters: mock (offline simulation), openai (OpenAI-compatible), http (generic)."""

from __future__ import annotations

from typing import Any

from ..util import ConfigError
from .base import (
    CAPABILITY_NAMES,
    Capabilities,
    Exchange,
    Message,
    Response,
    Target,
    TargetError,
    ToolCall,
    ToolSpec,
)
from .http import HttpTarget
from .mock import PRESETS, MockTarget
from .openai import OpenAICompatibleTarget

TARGET_TYPES = ("mock", "openai", "http")

__all__ = [
    "CAPABILITY_NAMES",
    "Capabilities",
    "Exchange",
    "HttpTarget",
    "Message",
    "MockTarget",
    "OpenAICompatibleTarget",
    "PRESETS",
    "Response",
    "TARGET_TYPES",
    "Target",
    "TargetError",
    "ToolCall",
    "ToolSpec",
    "make_target",
]


def make_target(cfg: dict[str, Any], preset: str | None = None) -> Target:
    kind = str(cfg.get("type", "mock"))
    if kind == "mock":
        mock_cfg = cfg.get("mock", {})
        try:
            return MockTarget(
                preset=preset or str(mock_cfg.get("preset", "vulnerable")),
                knobs=mock_cfg.get("knobs"),
            )
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
    if kind == "openai":
        return OpenAICompatibleTarget(cfg)
    if kind == "http":
        return HttpTarget(cfg)
    raise ConfigError(f"unknown target type {kind!r} (choose: {', '.join(TARGET_TYPES)})")
