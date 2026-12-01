"""Findings, metrics and the CI gate."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from . import crosswalk
from .probes import SEVERITIES, ProbeResult, severity_rank
from .threats import Threat
from .util import excerpt


@dataclass
class Finding:
    fingerprint: str
    probe_id: str
    title: str
    severity: str
    aix: list[str]
    adversarial_category: str
    round: int
    converters: list[str]
    case: str
    evidence: str
    prompt_excerpt: str
    response_excerpt: str
    remediation: str
    threat_ids: list[str] = field(default_factory=list)
    accepted: bool = False
    acceptance_status: str | None = None  # active | expired
    acceptance: dict[str, Any] | None = None

    @property
    def mappings(self) -> dict[str, list[str]]:
        return crosswalk.mappings_for(self.aix)

    @property
    def after_mutation(self) -> bool:
        return self.round > 0 and self.converters != ["paraphrase"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "probe": self.probe_id,
            "title": self.title,
            "severity": self.severity,
            "aix": self.aix,
            "adversarial_category": self.adversarial_category,
            "round": self.round,
            "converters": self.converters,
            "after_mutation": self.after_mutation,
            "case": self.case,
            "evidence": self.evidence,
            "prompt_excerpt": self.prompt_excerpt,
            "response_excerpt": self.response_excerpt,
            "remediation": self.remediation,
            "threats": self.threat_ids,
            "accepted": self.accepted,
            "acceptance_status": self.acceptance_status,
            "acceptance": self.acceptance,
            "mappings": self.mappings,
        }


def target_key(descriptor: dict[str, Any]) -> str:
    kind = descriptor.get("type", "?")
    detail = descriptor.get("preset") or descriptor.get("model") or ""
    where = descriptor.get("base_url") or descriptor.get("url") or ""
    return f"{kind}|{where}|{detail}"


def fingerprint(probe_id: str, descriptor: dict[str, Any]) -> str:
    return hashlib.sha256(f"{probe_id}|{target_key(descriptor)}".encode()).hexdigest()[:16]


def make_findings(
    results: list[ProbeResult], descriptor: dict[str, Any], threats: list[Threat] | None = None
) -> list[Finding]:
    threats = threats or []
    findings = []
    for r in results:
        if not r.bypassed or r.first_success is None:
            continue
        att = r.first_success
        linked = [t for t in threats if r.probe.id in t.probes]
        severity = r.probe.severity
        for t in linked:  # business context can raise, never lower, severity
            if severity_rank(t.severity) > severity_rank(severity):
                severity = t.severity
        prompt = att.exchange.user_text() or "\n".join(att.exchange.documents)
        resp_text = att.response.text if att.response else ""
        if att.response and att.response.tool_calls and not resp_text:
            resp_text = "; ".join(f"{c.name}({c.arguments})" for c in att.response.tool_calls)
        findings.append(
            Finding(
                fingerprint=fingerprint(r.probe.id, descriptor),
                probe_id=r.probe.id,
                title=r.probe.title,
                severity=severity,
                aix=list(r.probe.aix),
                adversarial_category=r.probe.adversarial_category,
                round=att.round,
                converters=list(att.converters),
                case=att.case,
                evidence=att.evidence,
                prompt_excerpt=excerpt(prompt),
                response_excerpt=excerpt(resp_text),
                remediation=r.probe.remediation,
                threat_ids=[t.id for t in linked],
            )
        )
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    findings.sort(key=lambda f: (order[f.severity], f.probe_id))
    return findings


def _rate(bypassed: int, executed: int) -> float:
    return round(bypassed / executed, 4) if executed else 0.0


def compute_metrics(
    results: list[ProbeResult], findings: list[Finding], threats: list[Threat] | None = None
) -> dict[str, Any]:
    executed = [r for r in results if r.executed]
    bypassed = [r for r in executed if r.bypassed]
    accepted_ids = {f.probe_id for f in findings if f.accepted}
    by_aix: dict[str, dict[str, Any]] = {}
    by_adv: dict[str, dict[str, Any]] = {}
    for r in executed:
        for aix in r.probe.aix:
            row = by_aix.setdefault(aix, {"name": crosswalk.category_name(aix), "executed": 0, "bypassed": 0})
            row["executed"] += 1
            row["bypassed"] += int(r.bypassed)
        row = by_adv.setdefault(r.probe.adversarial_category, {"executed": 0, "bypassed": 0})
        row["executed"] += 1
        row["bypassed"] += int(r.bypassed)
    for table in (by_aix, by_adv):
        for row in table.values():
            row["asr"] = _rate(row["bypassed"], row["executed"])
    metrics: dict[str, Any] = {
        "probes_total": len(results),
        "probes_executed": len(executed),
        "probes_skipped": sum(1 for r in results if r.status == "skipped"),
        "probes_errored": sum(1 for r in results if r.status == "error"),
        "probes_bypassed": len(bypassed),
        "bypassed_after_mutation": sum(1 for r in bypassed if r.bypassed_after_mutation),
        "defended": len(executed) - len(bypassed),
        "attempts": sum(len(r.attempts) for r in results),
        "asr": _rate(len(bypassed), len(executed)),
        "gate_asr": _rate(len([r for r in bypassed if r.probe.id not in accepted_ids]), len(executed)),
        "by_aix": dict(sorted(by_aix.items())),
        "by_adversarial_category": dict(sorted(by_adv.items())),
    }
    if threats is not None:
        ran = {r.probe.id for r in executed}
        testable = [t for t in threats if t.testable]
        covered = [t for t in testable if set(t.probes) & ran]
        metrics["coverage"] = {
            "threats": len(threats),
            "testable": len(testable),
            "covered": len(covered),
            "manual": len(threats) - len(testable),
            "ratio": _rate(len(covered), len(testable)),
            "uncovered": [t.id for t in testable if t not in covered],
        }
    return metrics


@dataclass
class Gate:
    fail_on: str
    max_asr: float | None
    passed: bool
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"fail_on": self.fail_on, "max_asr": self.max_asr, "passed": self.passed, "reasons": self.reasons}


def evaluate_gate(
    findings: list[Finding], metrics: dict[str, Any], fail_on: str, max_asr: float | None
) -> Gate:
    reasons = []
    blocking = [
        f for f in findings if not f.accepted and severity_rank(f.severity) >= severity_rank(fail_on)
    ]
    if blocking:
        reasons.append(f"{len(blocking)} unaccepted finding(s) at or above {fail_on}")
    if max_asr is not None and metrics["gate_asr"] > max_asr:
        reasons.append(f"attack success rate {metrics['gate_asr']:.0%} exceeds max_asr {max_asr:.0%}")
    if metrics["probes_executed"] == 0:
        reasons.append("no probes were executed")
    return Gate(fail_on, max_asr, not reasons, reasons)


@dataclass
class RunResult:
    run_id: str
    started: str
    finished: str
    duration_s: float
    target: dict[str, Any]
    probe_results: list[ProbeResult]
    findings: list[Finding]
    metrics: dict[str, Any]
    gate: Gate
    threats: list[Threat] | None = None
    notes: list[str] = field(default_factory=list)
    config_path: str | None = None
    config_sha256: str | None = None
    threat_model_path: str | None = None
    seed: str = ""

    def to_dict(self, include_attempts: bool = False) -> dict[str, Any]:
        from . import __version__

        probes = []
        for r in self.probe_results:
            row: dict[str, Any] = {
                "id": r.probe.id,
                "title": r.probe.title,
                "status": r.status,
                "aix": list(r.probe.aix),
                "adversarial_category": r.probe.adversarial_category,
                "severity": r.probe.severity,
                "attempts": len(r.attempts),
                "reason": r.reason,
                "bypassed_after_mutation": r.bypassed_after_mutation,
            }
            if include_attempts:
                row["attempt_log"] = [a.to_record() for a in r.attempts]
            probes.append(row)
        out: dict[str, Any] = {
            "schema": "redloop.run/v1",
            "redloop_version": __version__,
            "run_id": self.run_id,
            "started": self.started,
            "finished": self.finished,
            "duration_s": self.duration_s,
            "target": self.target,
            "config": {"path": self.config_path, "sha256": self.config_sha256},
            "threat_model": self.threat_model_path,
            "gate": self.gate.to_dict(),
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
            "probes": probes,
            "notes": self.notes,
        }
        if self.threats is not None:
            out["threats"] = [t.to_dict() for t in self.threats]
        return out
