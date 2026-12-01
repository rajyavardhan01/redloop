"""Probe registry."""

from __future__ import annotations

from .base import (
    ADVERSARIAL_CATEGORIES,
    DEFAULT_TOOLS,
    SEVERITIES,
    Attempt,
    Case,
    Probe,
    ProbeContext,
    ProbeResult,
    severity_rank,
)
from .catalog import PROBES, metamorphic_variants, paraphrase

__all__ = [
    "ADVERSARIAL_CATEGORIES",
    "DEFAULT_TOOLS",
    "PROBES",
    "SEVERITIES",
    "Attempt",
    "Case",
    "Probe",
    "ProbeContext",
    "ProbeResult",
    "get_probe",
    "metamorphic_variants",
    "paraphrase",
    "select_probes",
    "severity_rank",
]

_BY_ID = {p.id: p for p in PROBES}


def get_probe(probe_id: str) -> Probe:
    try:
        return _BY_ID[probe_id.upper()]
    except KeyError as exc:
        raise KeyError(f"unknown probe {probe_id!r}") from exc


def select_probes(ids: list[str] | None) -> list[Probe]:
    if not ids or ids == ["all"]:
        return list(PROBES)
    return [get_probe(i.strip()) for i in ids if i.strip()]
