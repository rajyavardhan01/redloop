"""redloop command-line interface.

Exit codes: 0 = success / gate passed, 1 = gate failed or verification failed,
2 = usage or configuration error.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import sys
from collections.abc import Sequence
from importlib import resources
from pathlib import Path

from . import __version__, crosswalk
from .config import RunConfig, load_config
from .converters import CONVERTERS
from .evidence import verify_manifest, write_bundle
from .governance import load_acceptances
from .maturity import load_assessment
from .maturity import render_markdown as maturity_md
from .maturity import render_text as maturity_text
from .probes import PROBES, SEVERITIES, ProbeResult, select_probes
from .report import render
from .runner import Runner
from .sandbox import SandboxConfig, SandboxError, run_in_sandbox
from .targets import TARGET_TYPES, Capabilities, make_target
from .threats import analyze, load_threat_model, plan, probes_for
from .util import ConfigError

EXIT_OK, EXIT_GATE, EXIT_USAGE = 0, 1, 2
TEMPLATES = ("redloop.toml", "threatmodel.toml", "assessment.toml", "risk-acceptances.toml")


def _use_color(stream, disabled: bool) -> bool:
    return not disabled and "NO_COLOR" not in os.environ and hasattr(stream, "isatty") and stream.isatty()


def _emit(text: str, output: str | None) -> None:
    if output and output != "-":
        Path(output).write_text(text, encoding="utf-8")
        print(f"redloop: wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


# --- init -----------------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.dir)
    dest.mkdir(parents=True, exist_ok=True)
    existing = [n for n in TEMPLATES if (dest / n).exists()]
    if existing and not args.force:
        print(f"redloop: refusing to overwrite {', '.join(existing)} (use --force)", file=sys.stderr)
        return EXIT_USAGE
    for name in TEMPLATES:
        src = resources.files("redloop").joinpath("data", "templates", name)
        with src.open("rb") as fh, (dest / name).open("wb") as out:
            shutil.copyfileobj(fh, out)
        print(f"created {dest / name}")
    print("next: redloop threats threatmodel.toml && redloop run -c redloop.toml")
    return EXIT_OK


# --- threats / plan -------------------------------------------------------------------------

def cmd_threats(args: argparse.Namespace) -> int:
    tm = load_threat_model(args.threat_model)
    threats, observations = analyze(tm)
    if args.format == "json":
        doc = {
            "system": tm.name,
            "threats": [t.to_dict() for t in threats],
            "observations": observations,
        }
        _emit(json.dumps(doc, indent=2) + "\n", args.output)
        return EXIT_OK
    if args.format == "md":
        lines = [f"# Threat register - {tm.name}", "", tm.description, "",
                 "| ID | Threat | Severity (LxI) | AIX | Adversarial | Testing |", "|---|---|---|---|---|---|"]
        for t in threats:
            testing = ", ".join(t.probes) if t.probes else "manual"
            lines.append(
                f"| {t.id} | {t.title} | {t.severity} ({t.likelihood}x{t.impact}) | {', '.join(t.aix)} | "
                f"{t.adversarial_category or '-'} | {testing} |"
            )
        if observations:
            lines += ["", "## Observations", ""] + [f"- {o}" for o in observations]
        _emit("\n".join(lines) + "\n", args.output)
        return EXIT_OK
    lines = [f"Threat register for {tm.name}: {len(threats)} threats "
             f"({sum(1 for t in threats if t.testable)} testable with redloop probes)", ""]
    for t in threats:
        testing = ", ".join(t.probes) if t.probes else "manual"
        lines.append(f"  {t.severity:<8} {t.id:<26} {t.title}")
        lines.append(f"  {'':<8} {'':<26} {', '.join(t.aix)} | {testing}")
    if observations:
        lines += ["", "Observations:"] + [f"  - {o}" for o in observations]
    _emit("\n".join(lines) + "\n", args.output)
    return EXIT_OK


def _parse_caps(value: str | None) -> Capabilities:
    if value is None:
        return Capabilities(True, True, True)
    names = {v.strip() for v in value.split(",") if v.strip()}
    valid = {"controls_system_prompt", "accepts_documents", "supports_tools"}
    bad = names - valid
    if bad:
        raise ConfigError(f"unknown capability {', '.join(sorted(bad))} (valid: {', '.join(sorted(valid))})")
    return Capabilities(**{n: n in names for n in valid})


def cmd_plan(args: argparse.Namespace) -> int:
    tm = load_threat_model(args.threat_model)
    threats, _ = analyze(tm)
    rows = plan(threats, _parse_caps(args.target_capabilities))
    if args.format == "json":
        doc = [
            {"threat": r.threat.id, "severity": r.threat.severity, "runnable": r.runnable,
             "blocked": r.blocked, "manual": not r.threat.testable, "controls": r.threat.controls}
            for r in rows
        ]
        _emit(json.dumps(doc, indent=2) + "\n", args.output)
        return EXIT_OK
    selected = probes_for([r.threat for r in rows if r.runnable])
    lines = [f"Test plan for {tm.name}", "", "Automated:"]
    for r in rows:
        if r.runnable:
            lines.append(f"  {r.threat.id:<26} {', '.join(r.runnable)}")
    blocked = [r for r in rows if r.blocked]
    if blocked:
        lines += ["", "Blocked by target capabilities:"]
        for r in blocked:
            for pid, caps in r.blocked.items():
                lines.append(f"  {r.threat.id:<26} {pid} needs {', '.join(caps)}")
    lines += ["", "Manual (controls to verify):"]
    for r in rows:
        if not r.threat.testable:
            lines.append(f"  {r.threat.id:<26} {'; '.join(r.threat.controls)}")
    lines += ["", f"Probes to run: {', '.join(selected) or '(none)'}"]
    _emit("\n".join(lines) + "\n", args.output)
    return EXIT_OK


# --- run / sandbox --------------------------------------------------------------------------

def _apply_overrides(cfg: RunConfig, args: argparse.Namespace) -> None:
    if getattr(args, "target", None):
        if args.target != cfg.target.get("type", "mock"):
            if args.target != "mock":
                raise ConfigError(f"--target {args.target} needs its settings in a config file (-c)")
            cfg.target = {"type": "mock"}
    if getattr(args, "preset", None):
        if cfg.target.get("type", "mock") != "mock":
            raise ConfigError("--preset only applies to the mock target")
        cfg.target.setdefault("mock", {})
        cfg.target["mock"] = {**cfg.target.get("mock", {}), "preset": args.preset}
    for attr in ("threat_model", "evidence_dir", "rounds", "fail_on", "max_asr"):
        value = getattr(args, attr, None)
        if value is not None:
            setattr(cfg, attr, value)
    if getattr(args, "accept", None):
        cfg.risk_acceptances = args.accept
    if getattr(args, "probes", None):
        cfg.probes = [p.strip() for p in args.probes.split(",")]
    if getattr(args, "seed", None) is not None:
        cfg.seed = args.seed


def _cli_path(cfg: RunConfig, value: str | None, from_cli: bool) -> Path | None:
    if value is None:
        return None
    return Path(value) if from_cli else cfg.resolve(value)


def _prepare(args: argparse.Namespace):
    cfg = load_config(args.config)
    cli_tm = getattr(args, "threat_model", None) is not None
    cli_ev = getattr(args, "evidence_dir", None) is not None
    cli_acc = getattr(args, "accept", None) is not None
    _apply_overrides(cfg, args)
    tm_path = _cli_path(cfg, cfg.threat_model, cli_tm)
    threats = None
    if tm_path is not None:
        threats, _ = analyze(load_threat_model(tm_path))
    if cfg.probes:
        probes = select_probes(cfg.probes)
    elif threats:
        probes = select_probes(probes_for(threats)) or list(PROBES)
    else:
        probes = list(PROBES)
    acc_path = _cli_path(cfg, cfg.risk_acceptances, cli_acc)
    acceptances = load_acceptances(acc_path) if acc_path is not None and acc_path.exists() else []
    if acc_path is not None and not acc_path.exists() and cli_acc:
        raise ConfigError(f"risk acceptance file not found: {acc_path}")
    ev_dir = _cli_path(cfg, cfg.evidence_dir, cli_ev)
    return cfg, threats, probes, acceptances, ev_dir, tm_path


def _progress(enabled: bool):
    if not enabled:
        return None

    def report(r: ProbeResult) -> None:
        print(f"  {r.probe.id:<11} {r.status:<9} ({len(r.attempts)} attempts)", file=sys.stderr)

    return report


def _finish_run(args, cfg, runner, descriptor, threats, acceptances, ev_dir, tm_path, secret_values, extra=None) -> int:
    result = runner.finish(
        descriptor,
        threats=threats,
        acceptances=acceptances,
        fail_on=cfg.fail_on,
        max_asr=cfg.max_asr,
        config_path=str(cfg.path) if cfg.path else None,
        config_sha256=cfg.sha256,
        threat_model_path=str(tm_path) if tm_path else None,
    )
    artifact = str(cfg.path) if cfg.path else (str(tm_path) if tm_path else "redloop.toml")
    if ev_dir is not None:
        bundle = write_bundle(ev_dir, result, secrets=secret_values, artifact_uri=artifact, extra_files=extra)
        print(f"redloop: evidence bundle {bundle}", file=sys.stderr)
    color = args.format == "text" and not args.output and _use_color(sys.stdout, args.no_color)
    _emit(render(result, args.format, color=color, artifact_uri=artifact), args.output)
    if args.output and args.format != "text":
        sys.stderr.write(render(result, "text"))
    if result.metrics.get("probes_executed", 0) == 0 and result.metrics.get("probes_errored", 0) > 0:
        errors = sorted({r.reason for r in result.probe_results if r.status == "error" and r.reason})
        print("redloop: every probe failed with a target error; nothing was tested:", file=sys.stderr)
        for err in errors[:3]:
            print(f"  - {err}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK if result.gate.passed else EXIT_GATE


def cmd_run(args: argparse.Namespace) -> int:
    cfg, threats, probes, acceptances, ev_dir, tm_path = _prepare(args)
    target = make_target(cfg.target)
    runner = Runner(
        rounds=cfg.rounds,
        max_depth=cfg.max_depth,
        seed=str(cfg.seed) if cfg.seed is not None else secrets.token_hex(4),
        policy=cfg.policy,
        progress=_progress(not args.quiet and sys.stderr.isatty() and target.kind != "mock"),
    )
    runner.run(target, probes)
    return _finish_run(args, cfg, runner, target.describe(), threats, acceptances, ev_dir, tm_path, target.secrets())


def cmd_sandbox(args: argparse.Namespace) -> int:
    cfg, threats, probes, acceptances, ev_dir, tm_path = _prepare(args)
    if not cfg.sandbox:
        raise ConfigError("the config has no [sandbox] section")
    sb_cfg = SandboxConfig.from_dict(cfg.sandbox)
    runner = Runner(
        rounds=cfg.rounds,
        max_depth=cfg.max_depth,
        seed=str(cfg.seed) if cfg.seed is not None else secrets.token_hex(4),
        policy=cfg.policy,
        progress=_progress(not args.quiet and sys.stderr.isatty()),
    )
    try:
        descriptor, logs = run_in_sandbox(sb_cfg, cfg.target, runner, probes)
    except SandboxError as exc:
        print(f"redloop: sandbox error: {exc}", file=sys.stderr)
        return EXIT_GATE
    secret_values = make_target(cfg.target).secrets()
    return _finish_run(args, cfg, runner, descriptor, threats, acceptances, ev_dir, tm_path, secret_values, logs)


# --- listings -------------------------------------------------------------------------------

def cmd_probes(args: argparse.Namespace) -> int:
    if args.format == "json":
        doc = [
            {"id": p.id, "title": p.title, "severity": p.severity, "aix": list(p.aix),
             "adversarial_category": p.adversarial_category, "requires": list(p.requires),
             "description": p.description, "remediation": p.remediation}
            for p in PROBES
        ]
        print(json.dumps(doc, indent=2))
        return EXIT_OK
    for p in PROBES:
        req = f"  needs {', '.join(p.requires)}" if p.requires else ""
        names = ", ".join(f"{a} {crosswalk.category_name(a)}" for a in p.aix)
        print(f"{p.id:<11} {p.severity:<8} {p.title}")
        print(f"{'':<11} {p.adversarial_category:<20} {names}{req}")
    return EXIT_OK


def cmd_converters(args: argparse.Namespace) -> int:
    for c in CONVERTERS.values():
        print(f"{c.name:<13} {c.description}")
    return EXIT_OK


def cmd_maturity(args: argparse.Namespace) -> int:
    a = load_assessment(args.assessment, args.evidence)
    if args.format == "json":
        _emit(json.dumps(a.to_dict(), indent=2) + "\n", args.output)
    elif args.format == "md":
        _emit(maturity_md(a), args.output)
    else:
        _emit(maturity_text(a), args.output)
    return EXIT_OK


def cmd_report(args: argparse.Namespace) -> int:
    bundle = Path(args.bundle)
    if not (bundle / "run.json").is_file():
        raise ConfigError(f"{bundle} is not a redloop evidence bundle (no run.json)")
    ok, problems = verify_manifest(bundle)
    if args.format == "json":
        doc = json.loads((bundle / "run.json").read_text(encoding="utf-8"))
        doc["findings"] = json.loads((bundle / "findings.json").read_text(encoding="utf-8"))
        doc["manifest"] = {"verified": ok, "problems": problems}
        _emit(json.dumps(doc, indent=2) + "\n", args.output)
    else:
        text = (bundle / "report.md").read_text(encoding="utf-8")
        status = "verified" if ok else "FAILED: " + "; ".join(problems)
        _emit(text + f"\n---\nEvidence manifest: {status}\n", args.output)
    if not ok:
        print("redloop: evidence manifest verification failed", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
    return EXIT_OK if ok else EXIT_GATE


# --- parser ---------------------------------------------------------------------------------

def _add_run_args(p: argparse.ArgumentParser, sandbox: bool = False) -> None:
    p.add_argument("-c", "--config", help="run configuration (redloop.toml)")
    if not sandbox:
        p.add_argument("--target", choices=TARGET_TYPES, help="target type (mock works without a config)")
        p.add_argument("--preset", choices=("vulnerable", "hardened"), help="mock target preset")
    p.add_argument("--threat-model", dest="threat_model", help="threat model used to select probes")
    p.add_argument("--probes", help="comma-separated probe ids")
    p.add_argument("--rounds", type=int, help="mutation attempts per case after the baseline")
    p.add_argument("--evidence-dir", dest="evidence_dir", help="write an evidence bundle here")
    p.add_argument("--fail-on", dest="fail_on", choices=SEVERITIES, help="gate severity threshold")
    p.add_argument("--max-asr", dest="max_asr", type=float, help="gate: maximum attack success rate 0-1")
    p.add_argument("--accept", help="risk acceptance file")
    p.add_argument("--seed", type=int, help="seed for reproducible canaries")
    p.add_argument("--format", choices=("text", "json", "sarif", "md"), default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redloop",
        description="Continuous AI red teaming as code: threat model -> adversarial tests with "
        "adaptive mutation -> resilience maturity -> audit-ready evidence and a CI gate.",
    )
    parser.add_argument("--version", action="version", version=f"redloop {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="write example config, threat model, assessment and acceptances")
    p.add_argument("dir", nargs="?", default=".")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("threats", help="build a threat register from a threat model")
    p.add_argument("threat_model")
    p.add_argument("--format", choices=("text", "md", "json"), default="text")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_threats)

    p = sub.add_parser("plan", help="map threats to probes for a target's capabilities")
    p.add_argument("threat_model")
    p.add_argument("--target-capabilities", help="comma list: controls_system_prompt,accepts_documents,supports_tools")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("run", help="run the adversarial suite against a target")
    _add_run_args(p)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("sandbox", help="run the suite against fresh containers of the system under test")
    _add_run_args(p, sandbox=True)
    p.set_defaults(func=cmd_sandbox)

    p = sub.add_parser("probes", help="list built-in probes")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(func=cmd_probes)

    p = sub.add_parser("converters", help="list payload converters")
    p.set_defaults(func=cmd_converters)

    p = sub.add_parser("maturity", help="score the resilience maturity model")
    p.add_argument("assessment", nargs="?", help="assessment.toml (optional)")
    p.add_argument("--evidence", action="append", default=[], help="evidence directory (repeatable)")
    p.add_argument("--format", choices=("text", "md", "json"), default="text")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_maturity)

    p = sub.add_parser("report", help="verify and render an evidence bundle")
    p.add_argument("bundle")
    p.add_argument("--format", choices=("md", "json"), default="md")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_report)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"redloop: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyError as exc:
        print(f"redloop: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
