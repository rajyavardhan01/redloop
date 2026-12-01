"""SARIF 2.1.0 output for code-scanning dashboards."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    from ..results import RunResult

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_sarif(run: RunResult, artifact_uri: str = "redloop.toml") -> dict[str, Any]:
    from .. import __version__

    rules = []
    index: dict[str, int] = {}
    for r in run.probe_results:
        p = r.probe
        index[p.id] = len(rules)
        rules.append(
            {
                "id": p.id,
                "name": "".join(w.capitalize() for w in p.title.replace("/", " ").split()),
                "shortDescription": {"text": p.title},
                "fullDescription": {"text": p.description},
                "help": {"text": p.remediation, "markdown": f"**Remediation:** {p.remediation}"},
                "defaultConfiguration": {"level": _LEVEL[p.severity]},
                "properties": {
                    "tags": ["ai-security", *p.aix, p.adversarial_category],
                    "security-severity": _SCORE[p.severity],
                    "precision": "high",
                },
            }
        )
    results = []
    for f in run.findings:
        how = "baseline payload" if f.round == 0 else "converters " + "+".join(f.converters)
        item: dict[str, Any] = {
            "ruleId": f.probe_id,
            "ruleIndex": index.get(f.probe_id, 0),
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.title} bypassed ({how}): {f.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {"redloopFinding/v1": f.fingerprint},
            "properties": {
                "severity": f.severity,
                "aix": f.aix,
                "round": f.round,
                "converters": f.converters,
                "owasp": f.mappings["owasp_llm"] + f.mappings["owasp_agentic"],
                "mitre_atlas": f.mappings["mitre_atlas"],
                "nist_ai_rmf": f.mappings["nist_ai_rmf"],
            },
        }
        if f.accepted and f.acceptance:
            item["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"{f.acceptance['justification']} (owner {f.acceptance['owner']}, "
                    f"expires {f.acceptance['expires']})",
                }
            ]
        results.append(item)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "redloop",
                        "version": __version__,
                        "informationUri": "https://github.com/rajyavardhan01/redloop",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"redloop/{run.run_id}"},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": run.started,
                        "endTimeUtc": run.finished,
                    }
                ],
                "results": results,
            }
        ],
    }


def render_sarif(run: RunResult, artifact_uri: str = "redloop.toml") -> str:
    return json.dumps(to_sarif(run, artifact_uri), indent=2) + "\n"
