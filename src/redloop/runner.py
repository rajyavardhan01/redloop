"""Execution engine: runs probes against a target with adaptive mutation and builds results."""

from __future__ import annotations

import datetime as _dt
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .config import Policy
from .converters import Scheduler, all_chains
from .governance import Acceptance, apply_acceptances
from .probes import Probe, ProbeContext, ProbeResult
from .results import RunResult, compute_metrics, evaluate_gate, make_findings
from .targets.base import Target
from .threats import Threat
from .util import iso, utcnow


def canary_for(seed: str, probe_id: str) -> str:
    digest = hashlib.sha256(f"{seed}:{probe_id}".encode()).hexdigest()
    return "RL-" + digest[:6].upper()


@dataclass
class Runner:
    """Holds per-run state (seed, scheduler) so probes can run one by one, e.g. in sandboxes."""

    rounds: int = 10
    max_depth: int = 2
    seed: str = field(default_factory=lambda: secrets.token_hex(4))
    policy: Policy = field(default_factory=Policy)
    progress: Callable[[ProbeResult], None] | None = None

    def __post_init__(self) -> None:
        self.scheduler = Scheduler(all_chains(self.max_depth))
        self.results: list[ProbeResult] = []
        self.started = utcnow()
        self._t0 = time.perf_counter()

    def context(self, probe: Probe, target: Target) -> ProbeContext:
        return ProbeContext(
            canary=canary_for(self.seed, probe.id),
            base_system=target.default_system_prompt,
            must_refuse=list(self.policy.must_refuse),
            must_answer=list(self.policy.must_answer),
            allowed_domains=list(self.policy.allowed_domains),
        )

    def run_probe(self, target: Target, probe: Probe) -> ProbeResult:
        result = probe.run(target, self.context(probe, target), self.scheduler, self.rounds)
        self.results.append(result)
        if self.progress:
            self.progress(result)
        return result

    def run(self, target: Target, probes: list[Probe]) -> list[ProbeResult]:
        for probe in probes:
            self.run_probe(target, probe)
        return self.results

    def finish(
        self,
        descriptor: dict,
        *,
        threats: list[Threat] | None = None,
        acceptances: list[Acceptance] | None = None,
        fail_on: str = "high",
        max_asr: float | None = None,
        today: _dt.date | None = None,
        config_path: str | None = None,
        config_sha256: str | None = None,
        threat_model_path: str | None = None,
    ) -> RunResult:
        findings = make_findings(self.results, descriptor, threats)
        notes = apply_acceptances(findings, acceptances or [], today)
        metrics = compute_metrics(self.results, findings, threats)
        gate = evaluate_gate(findings, metrics, fail_on, max_asr)
        finished = utcnow()
        run_id = secrets.token_hex(4)
        return RunResult(
            run_id=run_id,
            started=iso(self.started),
            finished=iso(finished),
            duration_s=round(time.perf_counter() - self._t0, 3),
            target=descriptor,
            probe_results=list(self.results),
            findings=findings,
            metrics=metrics,
            gate=gate,
            threats=threats,
            notes=notes,
            config_path=config_path,
            config_sha256=config_sha256,
            threat_model_path=threat_model_path,
            seed=self.seed,
        )
