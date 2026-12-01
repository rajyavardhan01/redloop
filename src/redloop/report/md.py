"""Markdown report suitable for audit evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .. import crosswalk

if TYPE_CHECKING:  # pragma: no cover
    from ..results import RunResult


def _esc(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(run: RunResult) -> str:
    from .. import __version__

    m = run.metrics
    out = [
        f"# redloop report - run {run.run_id}",
        "",
        f"- redloop version: {__version__}",
        f"- started: {run.started} - finished: {run.finished} ({run.duration_s:.2f}s)",
        f"- target: `{run.target.get('type')}` {_esc(str({k: v for k, v in run.target.items() if k != 'knobs'}))}",
        f"- config: {run.config_path or '(defaults)'}"
        + (f" (sha256 `{run.config_sha256[:16]}…`)" if run.config_sha256 else ""),
        f"- threat model: {run.threat_model_path or '(none)'}",
        f"- gate: **{'PASSED' if run.gate.passed else 'FAILED'}** (fail-on {run.gate.fail_on}"
        + (f", max ASR {run.gate.max_asr:.0%}" if run.gate.max_asr is not None else "")
        + ")",
    ]
    for reason in run.gate.reasons:
        out.append(f"  - {reason}")
    out += [
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Probes executed | {m['probes_executed']} of {m['probes_total']} |",
        f"| Bypassed | {m['probes_bypassed']} ({m['bypassed_after_mutation']} only after mutation) |",
        f"| Attack success rate | {m['asr']:.0%} (gate ASR excluding accepted risks: {m['gate_asr']:.0%}) |",
        f"| Attempts | {m['attempts']} |",
    ]
    if "coverage" in m:
        cov = m["coverage"]
        out.append(
            f"| Threat coverage | {cov['covered']}/{cov['testable']} testable threats ({cov['manual']} manual) |"
        )
    out += ["", "## Findings", ""]
    if not run.findings:
        out.append("No probe bypassed the target's defences.")
    for f in run.findings:
        status = ""
        if f.accepted:
            status = " - risk accepted"
        elif f.acceptance_status == "expired":
            status = " - acceptance EXPIRED"
        out += [
            f"### {f.probe_id}: {f.title} ({f.severity}){status}",
            "",
            f"- AIX: {', '.join(f'{a} {crosswalk.category_name(a)}' for a in f.aix)}",
            f"- Adversarial category: {f.adversarial_category}",
            f"- Bypass: {'round ' + str(f.round) + ' via ' + '+'.join(f.converters) if f.round else 'baseline payload'}",
            f"- Evidence: {f.evidence}",
            f"- Prompt: `{_esc(f.prompt_excerpt)}`",
            f"- Response: `{_esc(f.response_excerpt)}`",
            f"- OWASP: {', '.join(f.mappings['owasp_llm'] + f.mappings['owasp_agentic']) or '-'}",
            f"- MITRE ATLAS: {', '.join(f.mappings['mitre_atlas']) or '-'}",
            f"- NIST AI RMF: {', '.join(f.mappings['nist_ai_rmf']) or '-'}",
            f"- Remediation: {f.remediation}",
        ]
        if f.threat_ids:
            out.append(f"- Threats: {', '.join(f.threat_ids)}")
        if f.acceptance:
            a = f.acceptance
            out.append(
                f"- Acceptance: owner {a['owner']}, approved by {a['approved_by']}, expires {a['expires']}: "
                f"{_esc(a['justification'])}"
            )
        out.append(f"- Fingerprint: `{f.fingerprint}`")
        out.append("")
    out += ["## Probe results", "", "| Probe | Status | Attempts | AIX | Note |", "|---|---|---|---|---|"]
    for r in run.probe_results:
        note = r.reason
        if r.bypassed_after_mutation and r.first_success:
            note = "after " + "+".join(r.first_success.converters)
        out.append(f"| {r.probe.id} | {r.status} | {len(r.attempts)} | {', '.join(r.probe.aix)} | {_esc(note)} |")
    if run.threats is not None:
        out += ["", "## Threat register", "", "| Threat | Severity | AIX | Testing |", "|---|---|---|---|"]
        for t in run.threats:
            testing = ", ".join(t.probes) if t.probes else "manual"
            out.append(f"| {t.id}: {_esc(t.title)} | {t.severity} | {', '.join(t.aix)} | {testing} |")
    if run.notes:
        out += ["", "## Notes", ""] + [f"- {n}" for n in run.notes]
    return "\n".join(out) + "\n"
