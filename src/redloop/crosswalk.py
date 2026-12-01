"""Access to the vendored aixwalk crosswalk (AIX categories and framework mappings)."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

MAPPING_KEYS = ("owasp_llm", "owasp_agentic", "mitre_atlas", "nist_ai_rmf", "iso_42001")


def _read(*parts: str) -> Any:
    ref = resources.files("redloop").joinpath("data", "aixwalk", *parts)
    with ref.open(encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def dataset() -> dict[str, Any]:
    return _read("crosswalk.json")


@lru_cache(maxsize=1)
def categories() -> dict[str, dict[str, Any]]:
    return {c["id"]: c for c in dataset()["categories"]}


@lru_cache(maxsize=None)
def framework_titles(key: str) -> dict[str, str]:
    stem = dataset()["frameworks"][key]
    return {i["id"]: i["title"] for i in _read("frameworks", f"{stem}.json")["items"]}


def category(aix_id: str) -> dict[str, Any]:
    try:
        return categories()[aix_id]
    except KeyError as exc:
        raise KeyError(f"unknown aixwalk category: {aix_id}") from exc


def category_name(aix_id: str) -> str:
    return category(aix_id)["name"]


def mappings_for(aix_ids: list[str] | tuple[str, ...]) -> dict[str, list[str]]:
    """Union of framework mappings for several categories, order-preserving."""
    merged: dict[str, list[str]] = {k: [] for k in MAPPING_KEYS}
    for aix_id in aix_ids:
        cat = category(aix_id)
        for key in MAPPING_KEYS:
            for ident in cat["mappings"].get(key, []):
                if ident not in merged[key]:
                    merged[key].append(ident)
    return merged


def nist_ids() -> set[str]:
    return set(framework_titles("nist_ai_rmf"))


def nist_title(subcategory: str) -> str:
    return framework_titles("nist_ai_rmf").get(subcategory, "")
