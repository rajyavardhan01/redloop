"""Audit-ready evidence bundles with a SHA-256 manifest."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .report import render_markdown, render_sarif
from .results import RunResult
from .util import ConfigError, redact_text, sha256_bytes, sha256_file

MANIFEST = "MANIFEST.sha256"


def ci_context(environ: dict[str, str] | None = None) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    ci = any(env.get(k) for k in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL"))
    return {
        "ci": bool(ci),
        "commit": env.get("GITHUB_SHA") or env.get("CI_COMMIT_SHA"),
        "ref": env.get("GITHUB_REF") or env.get("CI_COMMIT_REF_NAME"),
        "workflow": env.get("GITHUB_WORKFLOW"),
    }


def bundle_name(run: RunResult) -> str:
    stamp = run.started.replace("-", "").replace(":", "")
    return f"{stamp}-{run.run_id}"


def write_bundle(
    root: str | Path,
    run: RunResult,
    *,
    secrets: list[str] | None = None,
    artifact_uri: str = "redloop.toml",
    extra_files: dict[str, bytes] | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    from . import __version__

    secrets = secrets or []
    out = Path(root) / bundle_name(run)
    out.mkdir(parents=True, exist_ok=False)
    run_doc = {
        "schema": "redloop.evidence/v1",
        "redloop_version": __version__,
        "run_id": run.run_id,
        "started": run.started,
        "finished": run.finished,
        "duration_s": run.duration_s,
        "config": {"path": run.config_path, "sha256": run.config_sha256},
        "threat_model": run.threat_model_path,
        "target": run.target,
        **ci_context(environ),
        "gate": run.gate.to_dict(),
        "metrics": run.metrics,
        "probes_run": [r.probe.id for r in run.probe_results if r.executed],
        "risk_acceptances": [f.acceptance for f in run.findings if f.acceptance],
    }
    files: dict[str, bytes] = {
        "run.json": json.dumps(run_doc, indent=2).encode(),
        "findings.json": json.dumps([f.to_dict() for f in run.findings], indent=2).encode(),
        "results.sarif": render_sarif(run, artifact_uri).encode(),
        "report.md": render_markdown(run).encode(),
    }
    lines = []
    for r in run.probe_results:
        for a in r.attempts:
            lines.append(json.dumps(a.to_record(), ensure_ascii=False))
    transcript = "\n".join(lines) + ("\n" if lines else "")
    files["transcript.jsonl"] = redact_text(transcript, secrets).encode("utf-8")
    for name, data in (extra_files or {}).items():
        if "/" in name or name in files or name == MANIFEST:
            raise ConfigError(f"invalid evidence file name {name!r}")
        files[name] = redact_text(data.decode("utf-8", "replace"), secrets).encode("utf-8")
    for name, data in files.items():
        (out / name).write_bytes(data)
    manifest = "".join(f"{sha256_bytes(files[n])}  {n}\n" for n in sorted(files))
    (out / MANIFEST).write_text(manifest, encoding="utf-8")
    return out


def verify_manifest(bundle: str | Path) -> tuple[bool, list[str]]:
    d = Path(bundle)
    man = d / MANIFEST
    if not man.is_file():
        return False, [f"{MANIFEST} missing"]
    problems = []
    listed = set()
    for line in man.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            digest, name = line.split("  ", 1)
        except ValueError:
            problems.append(f"malformed manifest line: {line!r}")
            continue
        listed.add(name)
        path = d / name
        if not path.is_file():
            problems.append(f"{name}: missing")
        elif sha256_file(path) != digest:
            problems.append(f"{name}: hash mismatch (modified after the run)")
    for path in d.iterdir():
        if path.is_file() and path.name != MANIFEST and path.name not in listed:
            problems.append(f"{path.name}: not listed in manifest")
    return not problems, problems


@dataclass
class BundleInfo:
    path: Path
    run: dict[str, Any]
    manifest_ok: bool


def find_bundles(paths: list[str | Path]) -> list[BundleInfo]:
    """Collect evidence bundles from bundle directories or evidence roots."""
    found: list[BundleInfo] = []
    for p in paths:
        base = Path(p)
        if (base / "run.json").is_file():
            candidates = [base]
        elif base.is_dir():
            candidates = sorted(c for c in base.iterdir() if c.is_dir() and (c / "run.json").is_file())
        else:
            candidates = []
        for c in candidates:
            try:
                doc = json.loads((c / "run.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            ok, _ = verify_manifest(c)
            found.append(BundleInfo(c, doc, ok))
    found.sort(key=lambda b: b.run.get("started", ""))
    return found
