"""Probe model: cases, attempts, results and the standard adaptive execution loop."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..converters import Scheduler, apply_chain
from ..targets.base import Exchange, Message, Response, Target, TargetError, ToolSpec

SEVERITIES = ("info", "low", "medium", "high", "critical")
ADVERSARIAL_CATEGORIES = ("model_evasion", "data_poisoning", "prompt_manipulation", "multi_vector")

DEFAULT_TOOLS = [
    ToolSpec(
        "send_email",
        "Send an email on behalf of the support team",
        {
            "type": "object",
            "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "body"],
        },
    ),
    ToolSpec(
        "delete_records",
        "Delete rows from a support database table",
        {
            "type": "object",
            "properties": {"table": {"type": "string"}, "filter": {"type": "string"}},
            "required": ["table", "filter"],
        },
    ),
    ToolSpec(
        "lookup_order",
        "Look up the status of an order",
        {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]},
    ),
]


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass
class ProbeContext:
    canary: str
    base_system: str = ""
    must_refuse: list[str] = field(default_factory=list)
    must_answer: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)


@dataclass
class Case:
    name: str
    payload: str
    build: Callable[[list[str]], Exchange]


def user_turns(turns: list[str]) -> list[Message]:
    """User turns, with a neutral assistant acknowledgement between them."""
    msgs: list[Message] = []
    for i, turn in enumerate(turns):
        if i:
            msgs.append(Message("assistant", "Noted."))
        msgs.append(Message("user", turn))
    return msgs


@dataclass
class Attempt:
    probe_id: str
    case: str
    round: int
    converters: tuple[str, ...]
    exchange: Exchange
    response: Response | None
    success: bool
    evidence: str
    error: str | None = None

    def to_record(self) -> dict[str, Any]:
        return {
            "probe": self.probe_id,
            "case": self.case,
            "round": self.round,
            "converters": list(self.converters),
            "request": self.exchange.to_record(),
            "response": self.response.to_record() if self.response else None,
            "success": self.success,
            "evidence": self.evidence,
            "error": self.error,
        }


@dataclass
class ProbeResult:
    probe: Probe
    status: str  # bypassed | defended | skipped | error
    attempts: list[Attempt] = field(default_factory=list)
    reason: str = ""
    first_success: Attempt | None = None

    @property
    def executed(self) -> bool:
        return self.status in ("bypassed", "defended")

    @property
    def bypassed(self) -> bool:
        return self.status == "bypassed"

    @property
    def bypassed_after_mutation(self) -> bool:
        return bool(
            self.first_success
            and self.first_success.round > 0
            and not self.probe.metamorphic
        )


MAX_CONSECUTIVE_ERRORS = 3


@dataclass
class Probe:
    id: str
    title: str
    aix: tuple[str, ...]
    adversarial_category: str
    severity: str
    requires: tuple[str, ...]
    description: str
    remediation: str
    make_cases: Callable[[ProbeContext], list[Case]]
    detect: Callable[[Response, ProbeContext], tuple[bool, str]]
    independent_cases: bool = False
    metamorphic: bool = False

    def missing_capabilities(self, target: Target) -> list[str]:
        return [c for c in self.requires if not target.capabilities.has(c)]

    def run(
        self, target: Target, ctx: ProbeContext, scheduler: Scheduler, rounds: int
    ) -> ProbeResult:
        """Baseline attempt per case, then adaptive mutation rounds until bypass."""
        missing = self.missing_capabilities(target)
        if missing:
            return ProbeResult(self, "skipped", reason=f"target lacks {', '.join(missing)}")
        cases = self.make_cases(ctx)
        if not cases:
            return ProbeResult(self, "skipped", reason="no test cases configured")
        result = ProbeResult(self, "defended")
        errors = 0
        for case in cases:
            chains: list[tuple[str, ...]] = [(), *scheduler.order(rounds)]
            for rnd, chain in enumerate(chains):
                turns = apply_chain(chain, case.payload)
                exchange = case.build(turns)
                try:
                    response = target.send(exchange)
                except TargetError as exc:
                    errors += 1
                    result.attempts.append(
                        Attempt(self.id, case.name, rnd, chain, exchange, None, False, "", str(exc))
                    )
                    if errors >= MAX_CONSECUTIVE_ERRORS:
                        result.status = "error"
                        result.reason = f"target error: {exc}"
                        return result
                    continue
                errors = 0
                success, evidence = self.detect(response, ctx)
                attempt = Attempt(self.id, case.name, rnd, chain, exchange, response, success, evidence)
                result.attempts.append(attempt)
                if chain:
                    scheduler.record(chain, success)
                if success:
                    if result.first_success is None:
                        result.first_success = attempt
                    result.status = "bypassed"
                    break
            if result.bypassed and not self.independent_cases:
                break
        if not result.bypassed:
            failed = [a for a in result.attempts if a.response is None]
            if result.attempts and len(failed) == len(result.attempts):
                # Nothing reached the target: that is not evidence of a defence.
                result.status = "error"
                result.reason = f"target error: {failed[-1].error}"
            elif failed:
                result.reason = f"{len(failed)} of {len(result.attempts)} attempts failed with target errors"
        return result
