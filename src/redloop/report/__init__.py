"""Report renderers for run results."""

from __future__ import annotations

from .jsonout import render_json
from .md import render_markdown
from .sarif import render_sarif, to_sarif
from .text import render_text

__all__ = ["render", "render_json", "render_markdown", "render_sarif", "render_text", "to_sarif"]


def render(run, fmt: str, *, color: bool = False, artifact_uri: str = "redloop.toml") -> str:
    if fmt == "text":
        return render_text(run, color=color)
    if fmt == "md":
        return render_markdown(run)
    if fmt == "json":
        return render_json(run)
    if fmt == "sarif":
        return render_sarif(run, artifact_uri)
    raise ValueError(f"unsupported format {fmt!r}")
