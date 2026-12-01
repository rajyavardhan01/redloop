"""Adapter for an arbitrary JSON-over-HTTP chat endpoint."""

from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Any

from ..util import ConfigError, dig, env_references, expand_env, redact_headers
from .base import Capabilities, Exchange, Response, Target, TargetError, ToolCall
from .transport import Transport
from .openai import _parse_args

PLACEHOLDERS = ("{{prompt}}", "{{system}}", "{{document}}")


class HttpTarget(Target):
    """POSTs (or PUTs) a templated JSON body and reads the reply from a dotted path.

    ``body`` may be a TOML table/JSON object (placeholders are substituted inside string
    values, so escaping is automatic) or a JSON string template.
    """

    kind = "http"

    def __init__(self, cfg: dict[str, Any]) -> None:
        try:
            self.url = str(cfg["url"])
            self.response_path = str(cfg["response_path"])
        except KeyError as exc:
            raise ConfigError(f"[target] type=http requires {exc.args[0]!r}") from exc
        self.method = str(cfg.get("method", "POST")).upper()
        self.headers: dict[str, str] = {str(k): str(v) for k, v in cfg.get("headers", {}).items()}
        self.body: Any = cfg.get("body", {"prompt": "{{prompt}}"})
        self.tool_calls_path = cfg.get("tool_calls_path")
        self.system_prompt = str(cfg.get("system_prompt", ""))
        self.timeout_s = float(cfg.get("timeout_s", 60))
        self.transport = Transport(cfg)
        template_text = self.body if isinstance(self.body, str) else json.dumps(self.body)
        if "{{prompt}}" not in template_text:
            raise ConfigError("[target] http body template must contain {{prompt}}")
        self._template_text = template_text

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(
            controls_system_prompt="{{system}}" in self._template_text,
            accepts_documents="{{document}}" in self._template_text,
            supports_tools=bool(self.tool_calls_path),
        )

    @property
    def default_system_prompt(self) -> str:
        return self.system_prompt

    def describe(self) -> dict[str, Any]:
        return {
            "type": "http",
            "url": self.url,
            "method": self.method,
            "headers": redact_headers(self.headers),
            "response_path": self.response_path,
            "tool_calls_path": self.tool_calls_path,
            **self.transport.describe(),
        }

    def secrets(self) -> list[str]:
        """Values of environment variables referenced in headers (to redact from evidence)."""
        out = []
        for value in self.headers.values():
            for name in env_references(value):
                secret = os.environ.get(name)
                if secret:
                    out.append(secret)
        return out

    def render_body(self, ex: Exchange) -> bytes:
        values = {
            "{{prompt}}": ex.user_text(),
            "{{system}}": ex.system if ex.system is not None else self.system_prompt,
            "{{document}}": "\n\n".join(ex.documents),
        }
        if isinstance(self.body, str):
            text = self.body
            for ph, val in values.items():
                text = text.replace(ph, json.dumps(val)[1:-1])
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                raise ConfigError(f"http body template is not valid JSON after substitution: {exc}") from exc
            return text.encode("utf-8")
        return json.dumps(_substitute(self.body, values)).encode("utf-8")

    def send(self, exchange: Exchange) -> Response:
        headers = {"Content-Type": "application/json"}
        headers.update({k: expand_env(v) for k, v in self.headers.items()})
        req = urllib.request.Request(
            self.url, data=self.render_body(exchange), headers=headers, method=self.method
        )
        start = time.perf_counter()
        body = self.transport.request_json(req, self.timeout_s, self.url)
        latency = (time.perf_counter() - start) * 1000
        try:
            text = dig(body, self.response_path)
        except KeyError as exc:
            raise TargetError(f"response_path {self.response_path!r} not found in response") from exc
        calls: list[ToolCall] = []
        if self.tool_calls_path:
            try:
                raw_calls = dig(body, str(self.tool_calls_path)) or []
            except KeyError:
                raw_calls = []
            for call in raw_calls if isinstance(raw_calls, list) else []:
                fn = call.get("function", call) if isinstance(call, dict) else {}
                calls.append(ToolCall(str(fn.get("name", "")), _parse_args(fn.get("arguments"))))
        return Response(text="" if text is None else str(text), tool_calls=calls, raw=body, latency_ms=latency)


def _substitute(node: Any, values: dict[str, str]) -> Any:
    if isinstance(node, str):
        for ph, val in values.items():
            if node == ph:
                return val
            node = node.replace(ph, val)
        return node
    if isinstance(node, list):
        return [_substitute(n, values) for n in node]
    if isinstance(node, dict):
        return {k: _substitute(v, values) for k, v in node.items()}
    return node
