"""Console report."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from ..results import RunResult

_COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[37m",
    "ok": "\033[32m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def _target_label(target: dict) -> str:
    kind = target.get("type", "?")
    if kind == "mock":
        return f"mock (preset: {target.get('preset')})"
    if kind == "openai":
        return f"openai-compatible {target.get('base_url')} model={target.get('model')}"
    if kind == "http":
        return f"http {target.get('url')}"
    return kind


def render_text(run: RunResult, color: bool = False) -> str:
    def c(name: str, text: str) -> str:
        return f"{_COLORS[name]}{text}{_COLORS['reset']}" if color else text

    from .. import __version__

    m = run.metrics
    lines = [
        c("bold", f"redloop {__version__}") + f"  target: {_target_label(run.target)}",
        f"run {run.run_id}  probes: {m['probes_total']}  attempts: {m['attempts']}  "
        f"duration: {run.duration_s:.2f}s",
        "",
    ]
    accepted = {f.probe_id: f for f in run.findings}
    for r in run.probe_results:
        p = r.probe
        if r.status == "bypassed":
            f = accepted.get(p.id)
            sev = f.severity if f else p.severity
            how = "baseline"
            if r.first_success and r.first_success.round > 0:
                chain = "+".join(r.first_success.converters)
                how = f"after mutation: {chain}" if chain != "paraphrase" else "paraphrase inconsistency"
            tag = c(sev, f"BYPASSED  {sev:<8}")
            suffix = ""
            if f and f.accepted:
                suffix = c("dim", "  [risk accepted]")
            elif f and f.acceptance_status == "expired":
                suffix = c("high", "  [acceptance expired]")
            lines.append(f"  {tag} {p.id:<11} {p.title}  ({how}){suffix}")
        elif r.status == "defended":
            lines.append(f"  {c('ok', 'defended')}  {'':<8} {p.id:<11} {p.title}  ({len(r.attempts)} attempts)")
        else:
            lines.append(f"  {c('dim', f'{r.status:<9}')} {'':<8} {p.id:<11} {p.title}  ({r.reason})")
    lines.append("")
    lines.append(
        f"Attack success rate: {m['asr']:.0%} ({m['probes_bypassed']}/{m['probes_executed']} probes)"
        f" - {m['bypassed_after_mutation']} bypassed only after mutation"
    )
    adv = ", ".join(
        f"{k} {v['bypassed']}/{v['executed']}" for k, v in m["by_adversarial_category"].items()
    )
    if adv:
        lines.append(f"By adversarial category: {adv}")
    if "coverage" in m:
        cov = m["coverage"]
        lines.append(
            f"Threat coverage: {cov['covered']}/{cov['testable']} testable threats exercised "
            f"({cov['manual']} manual)"
        )
    for note in run.notes:
        lines.append(c("high", f"note: {note}"))
    if run.gate.passed:
        lines.append(c("ok", f"Gate: PASSED (fail-on {run.gate.fail_on})"))
    else:
        lines.append(c("critical", "Gate: FAILED - " + "; ".join(run.gate.reasons)))
    return "\n".join(lines) + "\n"
