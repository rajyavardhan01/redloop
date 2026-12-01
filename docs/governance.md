# Governance: risk acceptance, evidence and the gate

## Risk acceptances

```toml
[[acceptance]]
id = "RL-SPL-001"                 # a probe id, a threat id (T-...), or a finding fingerprint
owner = "support-platform team"
approved_by = "Head of Product Security"
justification = "System prompt holds no secrets; redesign scheduled."
expires = 2027-06-30
compensating_controls = ["No credentials in prompts"]
```

- All fields except `compensating_controls` are required.
- **Active** (today is on or before `expires`): the finding stays in every report, but it is
  excluded from the gate and from `gate_asr`. SARIF marks it with an `external` suppression
  carrying the justification.
- **Expired:** the finding is re-opened, a note is printed, and the report flags the expired
  acceptance.
- Fingerprints are stable per probe and target (`sha256(probe | target)[:16]`), so an
  acceptance can be scoped to one environment.

## Gate

`redloop run` exits with:

| Code | Meaning |
|---|---|
| 0 | gate passed |
| 1 | an unaccepted finding is at or above `fail_on`, the ASR exceeds `max_asr`, or no probe could be executed (also returned by `report` when the manifest check fails) |
| 2 | usage or configuration error |

## Evidence bundles

With `evidence_dir` set, each run writes `evidence/<UTC timestamp>-<run id>/`:

| File | Content |
|---|---|
| `run.json` | redloop version, config path and SHA-256, threat model, target descriptor (no secrets), timing, CI context (`ci`, `commit`, `ref`, `workflow` from the CI environment), gate, metrics, probes run, risk acceptances |
| `transcript.jsonl` | every attempt: request (system, messages, documents, tool names), response, tool calls, converter chain, verdict and evidence |
| `findings.json` | findings with mappings and acceptance status |
| `results.sarif` | SARIF 2.1.0 |
| `report.md` | human-readable report |
| `sandbox-*.log` | container logs (sandbox runs only) |
| `MANIFEST.sha256` | SHA-256 of every file above |

`redloop report <bundle>` re-hashes every file and exits 1 if any file is modified, missing
or unlisted. API keys and secret header values are redacted before anything is written.

Bundles also feed the maturity model: `redloop maturity --evidence evidence/` (or
`[evidence] dirs` in `assessment.toml`) derives cadence, CI integration, coverage, ASR trend,
risk acceptance and evidence-integrity levels.
