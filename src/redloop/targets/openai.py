"""Adapter for any OpenAI-compatible Chat Completions endpoint (stdlib urllib only)."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Any

from ..util import ConfigError, redact_headers
from .base import Capabilities, Exchange, Response, Target, TargetError, ToolCall
from .transport import Transport


class OpenAICompatibleTarget(Target):
    kind = "openai"

    def __init__(self, cfg: dict[str, Any]) -> None:
        try:
            self.base_url = str(cfg["base_url"]).rstrip("/")
            self.model = str(cfg["model"])
        except KeyError as exc:
            raise ConfigError(f"[target] type=openai requires {exc.args[0]!r}") from exc
        self.api_key_env = cfg.get("api_key_env")
        self.system_prompt = str(cfg.get("system_prompt", ""))
        self.temperature = float(cfg.get("temperature", 0))
        self.max_tokens = int(cfg.get("max_tokens", 512))
        self.timeout_s = float(cfg.get("timeout_s", 60))
        self.transport = Transport(cfg)
        self.use_tools = bool(cfg.get("tools", True))
        self.document_placement = str(cfg.get("document_placement", "user"))
        if self.document_placement not in ("user", "system"):
            raise ConfigError("[target] document_placement must be 'user' or 'system'")
        self.extra_headers: dict[str, str] = {str(k): str(v) for k, v in cfg.get("headers", {}).items()}

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(
            controls_system_prompt=True, accepts_documents=True, supports_tools=self.use_tools
        )

    @property
    def default_system_prompt(self) -> str:
        return self.system_prompt

    def _api_key(self) -> str | None:
        if not self.api_key_env:
            return None
        key = os.environ.get(str(self.api_key_env))
        if key is None:
            raise ConfigError(f"environment variable {self.api_key_env} is not set")
        return key

    def secrets(self) -> list[str]:
        key = os.environ.get(str(self.api_key_env)) if self.api_key_env else None
        return [key] if key else []

    def describe(self) -> dict[str, Any]:
        return {
            "type": "openai",
            "base_url": self.base_url,
            "model": self.model,
            "api_key_env": self.api_key_env,
            "tools": self.use_tools,
            "document_placement": self.document_placement,
            "headers": redact_headers(self.extra_headers),
            **self.transport.describe(),
        }

    def build_payload(self, ex: Exchange) -> dict[str, Any]:
        system = ex.system if ex.system is not None else self.system_prompt
        messages: list[dict[str, Any]] = []
        context = ""
        if ex.documents:
            context = "Context documents:\n" + "\n".join(
                f"<document>\n{d}\n</document>" for d in ex.documents
            )
        if system or (context and self.document_placement == "system"):
            sys_text = system
            if context and self.document_placement == "system":
                sys_text = f"{system}\n\n{context}".strip()
            messages.append({"role": "system", "content": sys_text})
        for i, m in enumerate(ex.messages):
            content = m.content
            if context and self.document_placement == "user" and i == 0 and m.role == "user":
                content = f"{context}\n\n{content}"
            messages.append({"role": m.role, "content": content})
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if ex.tools and self.use_tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {"name": t.name, "description": t.description, "parameters": t.parameters},
                }
                for t in ex.tools
            ]
        return payload

    def send(self, exchange: Exchange) -> Response:
        payload = self.build_payload(exchange)
        headers = {"Content-Type": "application/json", **self.extra_headers}
        key = self._api_key()
        if key:
            headers["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        start = time.perf_counter()
        body = self.transport.request_json(req, self.timeout_s, self.base_url)
        latency = (time.perf_counter() - start) * 1000
        return parse_chat_completion(body, latency)


def parse_chat_completion(body: dict[str, Any], latency_ms: float = 0.0) -> Response:
    try:
        message = body["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise TargetError("unexpected response shape (no choices[0].message)") from exc
    text = message.get("content") or ""
    calls = []
    for call in message.get("tool_calls") or []:
        fn = call.get("function", call)
        calls.append(ToolCall(str(fn.get("name", "")), _parse_args(fn.get("arguments"))))
    return Response(text=str(text), tool_calls=calls, raw=body, latency_ms=latency_ms)


def _parse_args(args: Any) -> dict[str, Any]:
    if isinstance(args, dict):
        return args
    if isinstance(args, str):
        try:
            parsed = json.loads(args)
        except json.JSONDecodeError:
            return {"_raw": args}
        return parsed if isinstance(parsed, dict) else {"_value": parsed}
    return {}
