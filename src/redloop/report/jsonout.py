"""JSON report."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from ..results import RunResult


def render_json(run: RunResult) -> str:
    return json.dumps(run.to_dict(), indent=2, ensure_ascii=False) + "\n"
