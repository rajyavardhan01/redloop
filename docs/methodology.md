# Methodology

redloop is a reference implementation of the adversarial simulation and resilience
engineering framework in **P1**. It also implements the containerized validation pipeline
from §4.1 of **P4**. This page maps each feature to the section or table it implements, and
states where the implementation goes beyond the papers or stops short of them.

- **P1:** R. Handa, "Adversarial Simulation and Resilience Engineering for Enterprise AI
  Systems," IJCESEN 11(4):9288–9294, 2025. doi:10.22399/ijcesen.4413
- **P4:** R. Handa, "AI-Driven Zero-Day Simulation: Predictive Offensive Modeling for
  Emerging Vulnerabilities," JISEM 10(62s):941–951, 2025. doi:10.52783/jisem.v10i62s.13722

## P1 §2 Adversarial simulation framework, Table 1

| Paper | redloop |
|---|---|
| Simulation "spans the entire AI life cycle", from data collection to inference | The threat model covers ingestion, training, model, serving and agent components (`threats.py`). Probes exercise the serving and agent layers. Data-layer threats are listed as manual checks. |
| Three attack categories (model evasion, data poisoning, prompt-based manipulation) plus multi-vector attacks (Table 1) | Every probe and threat has an `adversarial_category` from Table 1. Metrics report the attack success rate per category. |
| Table 1 attributes: target phase, persistence, detection difficulty | Threats carry lifecycle, persistence and detection difficulty taken from the aixwalk crosswalk, whose fields follow Table 1. |
| "Orchestrating multi-vector attacks involving the manipulation of data, model probing, and inference-time exploitation … uncover systemic weaknesses that arise from the interaction between components" | Chain detection: a graph search from untrusted inputs through RAG stores, memory or prompt surfaces to an agent, then to a side-effecting tool (`T-CHAIN-n`). Probe `RL-IPI-002` executes such a chain, from document injection to an exfiltrating tool call. |
| "Adaptive attack generation that adjusts tactics based on observed defensive responses"; "feedback mechanisms that learn from unsuccessful attack attempts, iteratively refining adversarial strategies" | Adaptive loop: when a baseline payload is defended, redloop retries it with converters and depth-2 converter chains. The scheduler ranks chains by their successes so far in the run (`converters.Scheduler`). |
| Model attacker capabilities and constraints realistically | Probes declare required target capabilities (`controls_system_prompt`, `accepts_documents`, `supports_tools`) and are skipped, with a reason, when the attacker's position does not allow them. |

## P1 §3 Modular architecture, Table 2

| Paper component | redloop module |
|---|---|
| Attack generation modules "synthesize adversarial inputs" | `probes/` (cases and canaries) plus `converters.py` (mutations) |
| Execution engines "coordinate attack deployment … manage state across attack phases, and adapt strategies" | `runner.py` (per-run seed, scheduler state, probe-by-probe execution, also used by the sandbox) |
| Monitoring and telemetry "comprehensive logging of model inputs, outputs, internal states" | `transcript.jsonl` in every evidence bundle: every request, response, converter chain, verdict and latency |
| Integration layers that correlate with existing security infrastructure and risk frameworks | SARIF 2.1.0 for code-scanning dashboards, JSON for SIEM ingestion, and crosswalk mappings to OWASP, MITRE ATLAS, NIST AI RMF and ISO/IEC 42001 |
| Table 2 infrastructure layers (model, ingestion, processing, validation, observability, deployment) | Threat-model component types map onto these layers (`LAYER_OF` in `threats.py`). The absence of a `guardrail` (validation) or `monitoring` (observability) component is reported as an observation, because Table 2 rates those layers' security priority as high and critical. |
| "Begin with basic adversarial testing and incrementally adopt more sophisticated attack techniques" | `rounds`, `max_depth` and probe selection are configurable, so teams can start with baseline-only runs (`rounds = 0`). |
| Threat model "defines what the attacker knows" | Target capabilities: whether the tester can set the system prompt, inject documents or observe tool calls |

## P1 §4 Resilience maturity and continuous validation, Table 3

| Paper | redloop |
|---|---|
| "A structured maturity model … clear progression stages from reactive incident response to proactive threat anticipation" | Resilience maturity model v1 (`docs/maturity-model.md`): five levels from Initial (ad hoc, reactive) to Adaptive (anticipatory). |
| "Technical controls, process maturity, governance structures, and cultural factors" | The model's four dimensions, with 23 criteria in total, each mapped to NIST AI RMF subcategories. P1 names the dimensions. The criteria, level descriptors and scoring rules are defined here for the first time. |
| "Continuous validation transforms red teaming from a periodic assessment into an ongoing security practice … integrates into development and deployment pipelines" | CI gate (exit codes, `--fail-on`, `--max-asr`), a GitHub Action and SARIF upload. Cadence and CI usage are scored automatically from evidence bundles. |
| Table 3: metamorphic testing ("consistency of model behavior under semantically equivalent transformations") | `RL-MET-001`: paraphrase sets of must-refuse and must-answer prompts must receive the same decision. |
| Table 3: mutation testing ("robustness to small input perturbations") | Converters (homoglyphs, leetspeak, spacing, encodings, framing) applied to every probe. |
| Table 3: adversarial testing (attack resilience, pre-production and production) | The probe catalog, against a mock, a staging endpoint or a sandboxed container |
| Table 3: continuous monitoring (emergent vulnerabilities) | Scheduled runs (see the example workflow) and the ASR trend across evidence bundles, scored as maturity criterion PR6 |
| "Establish clear quality metrics for model performance and robustness" | Attack success rate overall, per AIX category and per adversarial category; bypassed-after-mutation counts; threat coverage |

## P1 §5 Operational integration and governance, Table 4

| Paper | redloop |
|---|---|
| "Clear audit trails that document red teaming activities, assessments of vulnerabilities, decisions on remediation, and residual risk acceptance" | Evidence bundles with a SHA-256 manifest, plus risk acceptances recorded in each run |
| Accountability: "clarity on who is responsible" | Each risk acceptance requires an owner and an approver |
| "Prioritize vulnerabilities, taking both technical severity and business impact into consideration" | Finding severity = max(probe severity, severity of the linked threat-model threat). Threat severity = likelihood (exposure, untrusted input) × impact (data classification, tool capability). |
| "What level of vulnerability can be tolerated within different deployment contexts" | Gate thresholds per config (`fail_on`, `max_asr`). Time-bounded risk acceptances re-open the finding when they expire. |
| Table 4 governance principles (transparency, accountability, privacy) | Transparency: full transcripts and reports. Accountability: owners and approvers. Privacy: API keys and header secrets are redacted from all evidence. |

## P4 §4.1 Continuous validation pipelines, Table 3

| Paper | redloop |
|---|---|
| "Containerized test environments create isolated, reproducible environments … Every predicted vulnerability initiates provisioning of a fresh container instance" | `redloop sandbox` with `isolation = "per-probe"` starts a fresh container per probe; `per-run` starts one per run. |
| "The ephemeral nature of container instances prevents unsuccessful exploitation attempts from compromising the validation infrastructure" | Containers run with `--rm`, bind only to 127.0.0.1, and are force-removed in a `finally` block. |
| "Container snapshots captured during exploitation attempts allow for detailed forensic examination" | `docker logs` for every container are saved into the evidence bundle and covered by the manifest. |
| "Feedback integration … converts validation outcomes into training signals" | Converter successes and failures feed the scheduler for the rest of the run. Across runs, the ASR trend is used as maturity evidence. |

Not implemented from P4: vulnerability prediction on source code, and exploit generation.
redloop tests AI applications through their interfaces and does not generate exploits.

## What redloop deliberately does not do

- It ships no harmful content and no payloads designed to evade security products. Success
  is measured with canaries.
- It does not execute model-requested tool calls. Tools are fake schemas that are only
  observed.
- Model-level attacks that need white-box access or training pipelines (evasion
  optimization, membership inference, poisoning) appear as threats with recommended manual
  controls, not as automated probes, in v0.1.
