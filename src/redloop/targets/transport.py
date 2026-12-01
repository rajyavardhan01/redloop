"""Shared HTTP transport for network targets: client-side pacing and polite retries.

Real endpoints rate-limit. ``requests_per_minute`` spaces requests out before they are sent,
and responses with status 429 or 5xx (and transient network errors) are retried with
exponential backoff, honouring a numeric ``Retry-After`` header when one is present.
"""

from __future__ import annotations

import gzip
import json
import time
import zlib
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from ..util import ConfigError
from .base import TargetError

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_SLEEP_S = 120.0


class Transport:
    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        try:
            self.requests_per_minute = float(cfg.get("requests_per_minute", 0))
            self.max_retries = int(cfg.get("max_retries", 3))
            self.backoff_s = float(cfg.get("backoff_s", 2.0))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"[target] invalid retry/pacing setting: {exc}") from exc
        if self.requests_per_minute < 0 or self.max_retries < 0 or self.backoff_s < 0:
            raise ConfigError("[target] requests_per_minute, max_retries and backoff_s must be >= 0")
        self._sleep = sleep
        self._clock = clock
        self._next_slot = 0.0
        self.retries = 0  # total retries performed, for evidence

    def describe(self) -> dict[str, Any]:
        return {
            "requests_per_minute": self.requests_per_minute,
            "max_retries": self.max_retries,
            "backoff_s": self.backoff_s,
        }

    def _pace(self) -> None:
        if self.requests_per_minute <= 0:
            return
        interval = 60.0 / self.requests_per_minute
        now = self._clock()
        if now < self._next_slot:
            self._sleep(self._next_slot - now)
            now = self._next_slot
        self._next_slot = now + interval

    def _retry_delay(self, attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), MAX_SLEEP_S)
            except ValueError:
                pass  # HTTP-date form: fall back to exponential backoff
        return min(self.backoff_s * (2**attempt), MAX_SLEEP_S)

    def request_json(self, req: urllib.request.Request, timeout: float, label: str) -> Any:
        """Send ``req`` and return the decoded JSON body, retrying transient failures."""
        attempt = 0
        while True:
            self._pace()
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read()
                    status = getattr(resp, "status", None)
                    headers = getattr(resp, "headers", None)
                    content_type = headers.get("Content-Type", "") if headers else ""
                    encoding = (headers.get("Content-Encoding", "") if headers else "").lower()
            except urllib.error.HTTPError as exc:
                if exc.code in RETRY_STATUSES and attempt < self.max_retries:
                    delay = self._retry_delay(attempt, exc.headers.get("Retry-After") if exc.headers else None)
                    attempt += 1
                    self.retries += 1
                    self._sleep(delay)
                    continue
                raise TargetError(f"HTTP {exc.code} from {label}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < self.max_retries:
                    delay = self._retry_delay(attempt, None)
                    attempt += 1
                    self.retries += 1
                    self._sleep(delay)
                    continue
                raise TargetError(f"cannot reach {label}: {exc}") from exc
            raw = _decompress(raw, encoding)
            try:
                return json.loads(raw.decode("utf-8-sig"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise TargetError(_not_json_message(status, content_type, raw)) from exc


def _decompress(raw: bytes, encoding: str) -> bytes:
    try:
        if encoding == "gzip" or raw[:2] == b"\x1f\x8b":
            return gzip.decompress(raw)
        if encoding == "deflate":
            return zlib.decompress(raw)
    except (OSError, zlib.error, EOFError):
        return raw
    return raw


def _not_json_message(status: int | None, content_type: str, raw: bytes) -> str:
    snippet = " ".join(raw[:200].decode("utf-8", "replace").split())
    if not snippet:
        snippet = "<empty body>"
    return (
        f"response was not JSON (HTTP {status if status is not None else '?'}, "
        f"content-type {content_type or 'unset'}): {snippet!r}"
    )
