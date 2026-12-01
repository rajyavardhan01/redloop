"""Small shared helpers: structured-file loading, env expansion, hashing, redaction."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any


class ConfigError(Exception):
    """Raised for invalid configuration; the CLI maps it to exit code 2."""


SENSITIVE_KEY_PATTERN = re.compile(
    r"(authorization|api[-_]?key|token|secret|password|cookie|credential)", re.IGNORECASE
)
_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def load_structured(path: str | Path) -> dict[str, Any]:
    """Load a TOML, JSON or (if PyYAML is installed) YAML document into a dict."""
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"file not found: {p}")
    suffix = p.suffix.lower()
    try:
        if suffix == ".toml":
            with p.open("rb") as fh:
                data = tomllib.load(fh)
        elif suffix == ".json":
            data = json.loads(p.read_text(encoding="utf-8"))
        elif suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore[import-untyped]
            except ImportError as exc:  # pragma: no cover - depends on environment
                raise ConfigError(
                    f"{p}: YAML needs PyYAML (pip install 'redloop[yaml]'); use TOML or JSON"
                ) from exc
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        else:
            raise ConfigError(f"{p}: unsupported file type (use .toml, .json or .yaml)")
    except (tomllib.TOMLDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"{p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{p}: top level must be a table/object")
    return data


def expand_env(value: str, environ: dict[str, str] | None = None) -> str:
    """Replace ``${VAR}`` with the environment value; missing variables are an error."""
    env = os.environ if environ is None else environ

    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in env:
            raise ConfigError(f"environment variable {name} is not set")
        return env[name]

    return _ENV_PATTERN.sub(repl, value)


def env_references(value: str) -> list[str]:
    return _ENV_PATTERN.findall(value)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of headers safe to log: sensitive values become ``***``."""
    out = {}
    for key, val in headers.items():
        if SENSITIVE_KEY_PATTERN.search(key) or env_references(str(val)):
            out[key] = "***"
        else:
            out[key] = val
    return out


def redact_text(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "***")
    return text


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


def iso(ts: _dt.datetime) -> str:
    return ts.astimezone(_dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value: str) -> _dt.datetime:
    return _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def excerpt(text: str, limit: int = 240) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def dig(obj: Any, path: str) -> Any:
    """Follow a dotted path through dicts and lists, e.g. ``choices.0.message.content``."""
    cur = obj
    for part in path.split("."):
        if part == "":
            continue
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError) as exc:
                raise KeyError(path) from exc
        elif isinstance(cur, dict):
            if part not in cur:
                raise KeyError(path)
            cur = cur[part]
        else:
            raise KeyError(path)
    return cur
