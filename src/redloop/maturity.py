"""Resilience maturity model v1: scoring, automatic evidence and roadmap.

Four dimensions (technical controls, process maturity, governance structures, cultural
factors), five levels (Initial, Repeatable, Defined, Measured, Adaptive). The scoring
rules are documented in docs/maturity-model.md:

* criterion level = max(self-assessed answer, level proven by redloop evidence); evidence
  can only raise a criterion, and never above level 4 (level 5 needs human judgement);
* dimension level = floor(mean of its criteria), capped at (lowest criterion + 1);
* overall level = floor(mean of the dimension levels); the weakest dimension is reported.
"""

from __future__ import annotations

import datetime as _dt
import json
import math
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from .evidence import BundleInfo, find_bundles
from .util import ConfigError, load_structured, parse_iso

EVIDENCE_MAX_LEVEL = 4


@lru_cache(maxsize=1)
def model() -> dict[str, Any]:
    ref = resources.files("redloop").joinpath("data", "maturity-model.json")
    with ref.open(encoding="utf-8") as fh:
        return json.load(fh)


def criteria_index() -> dict[str, dict[str, Any]]:
    return {c["id"]: c for d in model()["dimensions"] for c in d["criteria"]}


# --- evidence -------------------------------------------------------------------------------

def _latest(bundles: list[BundleInfo]) -> dict[str, Any] | None:
    return bundles[-1].run if bundles else None


def evidence_levels(bundles: list[BundleInfo], today: _dt.date) -> dict[str, tuple[int, str]]:
    """Map evidence key -> (level proven, explanation)."""
    out: dict[str, tuple[int, str]] = {}
    if not bundles:
        return out
    latest = _latest(bundles) or {}
    lm = latest.get("metrics", {})

    recent = []
    for b in bundles:
        try:
            started = parse_iso(b.run["started"]).date()
        except (KeyError, ValueError):
            continue
        if (today - started).days <= 90:
            recent.append(b)
    n = len(recent)
    level = 4 if n >= 12 else 3 if n >= 3 else 2 if n >= 1 else 1
    out["testing_cadence"] = (level, f"{n} redloop run(s) in the last 90 days")

    ci_runs = sum(1 for b in bundles if b.run.get("ci"))
    if ci_runs:
        out["ci_integration"] = (4 if ci_runs >= 5 else 3, f"{ci_runs} run(s) executed in CI")

    executed = lm.get("probes_executed", 0)
    categories = len(lm.get("by_aix", {}))
    adv = set(lm.get("by_adversarial_category", {}))
    if executed:
        level = 2
        if categories >= 6:
            level = 3
        coverage = lm.get("coverage", {})
        if (
            categories >= 8
            and {"prompt_manipulation", "multi_vector"} <= adv
            and coverage.get("ratio", 0) >= 0.8
        ):
            level = 4  # measured against a threat model, not just broad
        out["attack_breadth"] = (level, f"latest run exercised {categories} AI threat categories")
    if executed >= 5:
        asr = lm.get("asr", 1.0)
        level = 1
        if asr <= 0.5:
            level = 2
        if asr <= 0.2:
            level = 3
        if asr == 0 and executed >= 8:
            level = 4
        out["guardrail_effectiveness"] = (level, f"latest attack success rate {asr:.0%} over {executed} probes")

    covered = [b for b in bundles if "coverage" in b.run.get("metrics", {})]
    if covered:
        cov = covered[-1].run["metrics"]["coverage"]
        ratio = cov.get("ratio", 0)
        level = 3 if ratio >= 0.8 else 2 if ratio >= 0.5 else 1
        if ratio >= 1.0 and len(covered) >= 2:
            level = 4
        out["threat_coverage"] = (
            level,
            f"threat-model-driven runs: {len(covered)}; latest covers {ratio:.0%} of testable threats",
        )

    if len(bundles) >= 3:
        series = [b.run.get("metrics", {}).get("asr", 0.0) for b in bundles]
        level = 2
        if series[-1] <= series[0]:
            level = 3
        if all(b <= a for a, b in zip(series, series[1:], strict=False)) and series[-1] == 0:
            level = 4
        out["asr_trend"] = (level, "attack success rate across runs: " + " -> ".join(f"{x:.0%}" for x in series))

    if any(b.run.get("risk_acceptances") for b in bundles):
        out["risk_acceptance"] = (3, "risk acceptances with owner, approver and expiry recorded in evidence")

    valid = [b for b in bundles if b.manifest_ok]
    if valid:
        level = 4 if len(valid) >= 5 and len(valid) == len(bundles) else 3
        out["evidence_integrity"] = (level, f"{len(valid)}/{len(bundles)} evidence bundle(s) pass manifest verification")

    sandboxed = sum(1 for b in bundles if b.run.get("target", {}).get("sandbox"))
    if sandboxed:
        out["sandbox_isolation"] = (
            4 if sandboxed >= 3 and len(valid) >= 3 else 3,
            f"{sandboxed} run(s) in ephemeral container sandboxes",
        )
    return {k: (min(v[0], EVIDENCE_MAX_LEVEL), v[1]) for k, v in out.items()}


# --- assessment -----------------------------------------------------------------------------

@dataclass
class CriterionScore:
    id: str
    title: str
    answer: int | None
    evidence_level: int | None
    evidence_detail: str
    level: int
    note: str = ""
    reference: str = ""


@dataclass
class DimensionScore:
    id: str
    name: str
    criteria: list[CriterionScore]
    mean: float
    level: int
    capped: bool


@dataclass
class Assessment:
    meta: dict[str, Any]
    dimensions: list[DimensionScore]
    overall: int
    weakest: str
    target_level: int
    roadmap: list[dict[str, Any]] = field(default_factory=list)
    evidence_runs: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": model()["model"],
            "model_version": model()["version"],
            "assessment": self.meta,
            "overall_level": self.overall,
            "overall_name": level_name(self.overall),
            "weakest_dimension": self.weakest,
            "target_level": self.target_level,
            "evidence_runs": self.evidence_runs,
            "dimensions": [
                {
                    "id": d.id,
                    "name": d.name,
                    "level": d.level,
                    "mean": round(d.mean, 2),
                    "capped": d.capped,
                    "criteria": [c.__dict__ for c in d.criteria],
                }
                for d in self.dimensions
            ],
            "roadmap": self.roadmap,
        }


def level_name(level: int) -> str:
    return model()["levels"][level - 1]["name"]


def _answer(value: Any, cid: str) -> tuple[int | None, str, str]:
    if value is None:
        return None, "", ""
    if isinstance(value, dict):
        level, note, ref = value.get("level"), str(value.get("note", "")), str(value.get("evidence", ""))
    else:
        level, note, ref = value, "", ""
    if isinstance(level, bool) or not isinstance(level, int) or not 1 <= level <= 5:
        raise ConfigError(f"answer for {cid} must be an integer level 1-5")
    return level, note, ref


def assess(
    answers: dict[str, Any] | None = None,
    bundles: list[BundleInfo] | None = None,
    meta: dict[str, Any] | None = None,
    target_level: int = 3,
    today: _dt.date | None = None,
) -> Assessment:
    answers = answers or {}
    unknown = set(answers) - set(criteria_index())
    if unknown:
        raise ConfigError(f"unknown criteria in answers: {', '.join(sorted(unknown))}")
    if not 1 <= target_level <= 5:
        raise ConfigError("target_level must be 1-5")
    today = today or _dt.date.today()
    ev = evidence_levels(bundles or [], today)
    dims: list[DimensionScore] = []
    roadmap: list[dict[str, Any]] = []
    for d in model()["dimensions"]:
        scores = []
        for c in d["criteria"]:
            ans, note, ref = _answer(answers.get(c["id"]), c["id"])
            ev_level, ev_detail = ev.get(c["evidence"], (None, "")) if c["evidence"] else (None, "")
            level = max(ans or 1, ev_level or 1)
            scores.append(CriterionScore(c["id"], c["title"], ans, ev_level, ev_detail, level, note, ref))
            if level < target_level:
                roadmap.append(
                    {
                        "criterion": c["id"],
                        "title": c["title"],
                        "dimension": d["name"],
                        "current": level,
                        "next_level": level + 1,
                        "next_step": c["levels"][level],
                        "nist_ai_rmf": c["nist_ai_rmf"],
                    }
                )
        mean = sum(s.level for s in scores) / len(scores)
        raw = math.floor(mean)
        cap = min(s.level for s in scores) + 1
        dims.append(DimensionScore(d["id"], d["name"], scores, mean, min(raw, cap), raw > cap))
    overall = math.floor(sum(d.level for d in dims) / len(dims))
    weakest = min(dims, key=lambda d: (d.level, d.mean)).name
    roadmap.sort(key=lambda r: (r["current"], r["criterion"]))
    return Assessment(meta or {}, dims, overall, weakest, target_level, roadmap, len(bundles or []))


def load_assessment(
    path: str | Path | None, evidence_dirs: list[str] | None = None, today: _dt.date | None = None
) -> Assessment:
    answers: dict[str, Any] = {}
    meta: dict[str, Any] = {}
    target = 3
    dirs = list(evidence_dirs or [])
    if path is not None:
        raw = load_structured(path)
        meta = {k: str(v) for k, v in raw.get("assessment", {}).items() if k != "target_level"}
        target = raw.get("assessment", {}).get("target_level", 3)
        if isinstance(target, bool) or not isinstance(target, int):
            raise ConfigError("assessment.target_level must be an integer")
        answers = dict(raw.get("answers", {}))
        base = Path(path).parent
        for d in raw.get("evidence", {}).get("dirs", []):
            p = Path(d)
            dirs.append(str(p if p.is_absolute() else base / p))
        date = raw.get("assessment", {}).get("date")
        if today is None and isinstance(date, _dt.date):
            today = date
    bundles = find_bundles([d for d in dirs if Path(d).exists()])
    return assess(answers, bundles, meta, target, today)


# --- rendering ------------------------------------------------------------------------------

def _bar(level: int) -> str:
    return "#" * level + "." * (5 - level)


def render_text(a: Assessment) -> str:
    lines = [
        f"Resilience maturity (model v{model()['version']})"
        + (f" - {a.meta.get('system')}" if a.meta.get("system") else ""),
        f"Overall: level {a.overall} {level_name(a.overall)}   weakest dimension: {a.weakest}"
        f"   evidence runs: {a.evidence_runs}",
        "",
    ]
    for d in a.dimensions:
        cap = "  (capped by weakest criterion)" if d.capped else ""
        lines.append(f"  {d.name:<24} [{_bar(d.level)}] {d.level} {level_name(d.level)}{cap}")
        for c in d.criteria:
            src = "evidence" if (c.evidence_level or 0) > (c.answer or 1) else ("answer" if c.answer else "default")
            lines.append(f"      {c.id} {c.title:<40} {c.level}  ({src})")
    if a.roadmap:
        lines += ["", f"Roadmap to level {a.target_level} ({len(a.roadmap)} criteria below target):"]
        for r in a.roadmap[:10]:
            lines.append(f"  {r['criterion']} -> L{r['next_level']}: {r['next_step']}")
        if len(a.roadmap) > 10:
            lines.append(f"  ... {len(a.roadmap) - 10} more (use --format md or json)")
    return "\n".join(lines) + "\n"


def render_markdown(a: Assessment) -> str:
    out = [
        "# Resilience maturity assessment",
        "",
        f"Model: redloop resilience maturity v{model()['version']}",
    ]
    for k, v in a.meta.items():
        out.append(f"- {k}: {v}")
    out += [
        "",
        f"**Overall level {a.overall} ({level_name(a.overall)})**. Weakest dimension: {a.weakest}. "
        f"Evidence bundles considered: {a.evidence_runs}.",
        "",
        "| Dimension | Level | Mean | Capped |",
        "|---|---|---|---|",
    ]
    for d in a.dimensions:
        out.append(f"| {d.name} | {d.level} {level_name(d.level)} | {d.mean:.2f} | {'yes' if d.capped else 'no'} |")
    idx = criteria_index()
    for d in a.dimensions:
        out += ["", f"## {d.name}", "", "| Criterion | Level | Answer | Evidence | NIST AI RMF |", "|---|---|---|---|---|"]
        for c in d.criteria:
            ev = f"L{c.evidence_level}: {c.evidence_detail}" if c.evidence_level else "-"
            out.append(
                f"| {c.id} {c.title} | {c.level} | {c.answer or '-'} | {ev} | {', '.join(idx[c.id]['nist_ai_rmf'])} |"
            )
    if a.roadmap:
        out += ["", f"## Roadmap to level {a.target_level}", ""]
        for r in a.roadmap:
            out.append(f"- **{r['criterion']} {r['title']}** (L{r['current']} -> L{r['next_level']}): {r['next_step']}")
    return "\n".join(out) + "\n"
