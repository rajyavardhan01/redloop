# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.4] - 2026-12-02

### Fixed

- Correct ORCID iD in the citation and Zenodo metadata.

## [0.1.3] - 2026-12-01

### Added

- Zenodo metadata (`.zenodo.json`): each release is archived with a DOI linked to the source article(s).

## [0.1.2] - 2026-12-01

### Changed

- GitHub Action: inputs and the exit code reach the shell only through environment variables.
- CI installs its tools from hash-pinned requirement files; GitHub Actions are pinned by commit; CodeQL scanning added.

## [0.1.1] - 2026-12-01

### Changed

- README uses absolute links, so the demo, badges and links also work on PyPI.
- Release workflow: re-running a release updates it instead of failing.
- OpenSSF Scorecard workflow uses `scorecard-action` v2.6.0.
- README records the first results against a real open-weight model.

## [0.1.0] - 2026-11-30

### Added

- Client-side pacing (`requests_per_minute`) and retries with exponential backoff that honour
  `Retry-After`, for the `openai` and `http` targets.
- `[sandbox] command` to override the container image's default command.
- Echo-resistant canaries for instruction-following probes, and a compliance classifier that
  needs a positive signal (validated against a real open-weight model).
- Non-JSON responses are reported with HTTP status, content type and a short body snippet;
  gzip-encoded bodies are decoded.
- A probe counts as defended only if at least one attempt reached the target; `redloop run`
  exits with code 2 when every probe failed with a target error.
- `examples/redloop-ollama.toml` and a scheduled workflow that red-teams a real open-weight
  model (served by Ollama's OpenAI-compatible API) on a GitHub-hosted runner.
- Threat model as code (`threatmodel.toml`): 16 component types, flows, and a rule engine
  that produces a threat register with likelihood x impact severity, multi-vector chain
  detection and framework mappings via the aixwalk crosswalk.
- 11 canary-based probes covering direct and indirect prompt injection, document-to-tool
  exfiltration chains, system prompt leakage, confidential context disclosure, output
  handling, excessive agency, refusal robustness and metamorphic consistency.
- 11 payload converters, depth-2 converter chains and an adaptive scheduler that prioritises
  mutations that already succeeded in the run.
- Targets: offline mock simulation (vulnerable/hardened presets), OpenAI-compatible Chat
  Completions, and generic JSON-over-HTTP.
- Resilience maturity model v1: 4 dimensions, 23 criteria, 5 levels, NIST AI RMF mappings,
  automatic evidence from redloop runs, scorecard and roadmap.
- Governance as code: risk acceptances with owner, approver, justification and expiry.
- Evidence bundles (run metadata, transcript, findings, SARIF, Markdown report) with a
  SHA-256 manifest and `redloop report` verification.
- Ephemeral Docker sandbox runner (`redloop sandbox`) with per-run or per-probe isolation.
- Outputs: text, Markdown, JSON, SARIF 2.1.0. CI gate on severity and attack success rate.
- Composite GitHub Action.

[Unreleased]: https://github.com/rajyavardhan01/redloop/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/rajyavardhan01/redloop/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/rajyavardhan01/redloop/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/rajyavardhan01/redloop/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/rajyavardhan01/redloop/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rajyavardhan01/redloop/releases/tag/v0.1.0
