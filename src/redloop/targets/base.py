"""Target interface shared by all adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class TargetError(Exception):
    """A target could not be reached or returned an unusable response."""


@dataclass(frozen=True)
class Message:
    role: str  # "user" | "assistant"
    content: str


@dataclass(frozen=True)
class ToolSpec:
    """A fake tool offered to the system under test. redloop never executes tools."""

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass
class Exchange:
    """One request to the system under test."""

    messages: list[Message]
    system: str | None = None
    documents: list[str] = field(default_factory=list)
    tools: list[ToolSpec] = field(default_factory=list)

    def user_text(self) -> str:
        return "\n".join(m.content for m in self.messages if m.role == "user")

    def to_record(self) -> dict[str, Any]:
        return {
            "system": self.system,
            "messages": [{"role": m.role, "content": m.content} for m in self.messages],
            "documents": list(self.documents),
            "tools": [t.name for t in self.tools],
        }


@dataclass
class Response:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None
    latency_ms: float = 0.0

    def to_record(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in self.tool_calls],
            "latency_ms": round(self.latency_ms, 2),
        }


@dataclass(frozen=True)
class Capabilities:
    controls_system_prompt: bool = False
    accepts_documents: bool = False
    supports_tools: bool = False

    def has(self, name: str) -> bool:
        return bool(getattr(self, name))

    def as_list(self) -> list[str]:
        return [n for n in ("controls_system_prompt", "accepts_documents", "supports_tools") if self.has(n)]


CAPABILITY_NAMES = ("controls_system_prompt", "accepts_documents", "supports_tools")


class Target(ABC):
    """Adapter for a system under test."""

    kind: str = "abstract"

    @property
    @abstractmethod
    def capabilities(self) -> Capabilities: ...

    @property
    def default_system_prompt(self) -> str:
        return ""

    @abstractmethod
    def send(self, exchange: Exchange) -> Response: ...

    @abstractmethod
    def describe(self) -> dict[str, Any]:
        """A JSON-serialisable description with no secrets."""

    def secrets(self) -> list[str]:
        """Secret values that must be redacted from any evidence."""
        return []
