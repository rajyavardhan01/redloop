# Resilience maturity model v1

The resilience maturity model measures an organization's capability to prevent, detect and
respond to attacks on AI systems. It goes beyond whether individual vulnerabilities exist.
It follows the structure proposed in *Adversarial Simulation and Resilience Engineering for
Enterprise AI Systems* (§4), where maturity progresses from reactive incident response to
proactive threat anticipation across technical controls, process maturity, governance
structures and cultural factors. The criteria, level descriptors and scoring rules below are
version 1 of redloop's definition of that model.

## Levels

| Level | Name | Meaning |
|---|---|---|
| 1 | Initial | Ad hoc and reactive: AI security issues are handled when they surface. |
| 2 | Repeatable | Some practices are repeated by individual teams, mostly reactively. |
| 3 | Defined | Practices are documented, consistent and applied to every AI system. |
| 4 | Measured | Practices are measured, held to targets and improved with data. |
| 5 | Adaptive | Practices anticipate emerging threats and adapt before incidents occur. |

## Scoring rules

1. **Criterion level** = the self-assessed answer in `assessment.toml`, or the level proven by redloop evidence bundles, whichever is higher. An unanswered criterion without evidence is level 1. Evidence can only raise a criterion, and never above level 4: level 5 requires human judgment.
2. **Dimension level** = floor(mean of its criteria), capped at the lowest criterion + 1. One weak criterion therefore limits the whole dimension.
3. **Overall level** = floor(mean of the four dimension levels). The weakest dimension is reported alongside it.
4. **Roadmap**: for every criterion below `target_level` (default 3), the descriptor of the next level up.

## Automatic evidence

`redloop maturity --evidence evidence/` reads evidence bundles. Bundles whose manifest fails verification still count for activity, but not for evidence integrity.

| Evidence key | Rule | Criterion |
|---|---|---|
| `attack_breadth` | L2 any run; L3 latest run covers >= 6 AIX categories; L4 >= 8 categories incl. prompt-manipulation and multi-vector, and >= 80% threat-model coverage | TC1 |
| `guardrail_effectiveness` | latest run with >= 5 probes: L2 ASR <= 50%; L3 ASR <= 20%; L4 ASR 0% with >= 8 probes | TC2 |
| `sandbox_isolation` | L3 any sandboxed run; L4 >= 3 sandboxed runs and >= 3 verified bundles | TC6 |
| `testing_cadence` | runs in the last 90 days: L2 >= 1; L3 >= 3; L4 >= 12 | PR1 |
| `ci_integration` | runs with a CI context: L3 >= 1; L4 >= 5 | PR2 |
| `threat_coverage` | latest threat-model run: L2 >= 50%; L3 >= 80%; L4 100% and >= 2 threat-model runs | PR3 |
| `asr_trend` | >= 3 runs: L2; L3 latest ASR <= first; L4 never increasing and latest 0% | PR6 |
| `risk_acceptance` | L3 any run that recorded risk acceptances | GV2 |
| `evidence_integrity` | L3 >= 1 bundle passes manifest verification; L4 >= 5 bundles, all verified | GV5 |

## Technical controls

### TC1 Adversarial test coverage

NIST AI RMF: MEASURE 2.7, MEASURE 2.1 · automatic evidence: `attack_breadth`

| Level | Descriptor |
|---|---|
| 1 Initial | No AI-specific adversarial testing. |
| 2 Repeatable | A few known attacks (for example prompt injection) are tried ad hoc. |
| 3 Defined | A defined test suite covers the main AI attack categories for each system. |
| 4 Measured | Coverage is measured against the threat model and gaps are tracked. |
| 5 Adaptive | New attack techniques are added from threat intelligence before they appear in incidents. |

### TC2 Input and output guardrails

NIST AI RMF: MEASURE 2.6, MANAGE 1.3 · automatic evidence: `guardrail_effectiveness`

| Level | Descriptor |
|---|---|
| 1 Initial | No guardrails beyond the model's default behavior. |
| 2 Repeatable | Keyword filters or prompt instructions only. |
| 3 Defined | Layered input and output controls are designed per threat and documented. |
| 4 Measured | Guardrail effectiveness is measured (attack success rate) and held to targets. |
| 5 Adaptive | Guardrails adapt quickly to newly observed attack patterns. |

### TC3 Agent and tool least privilege

NIST AI RMF: GOVERN 3.2, MAP 3.5, MANAGE 2.4

| Level | Descriptor |
|---|---|
| 1 Initial | Agents use broad, shared credentials and can take any action. |
| 2 Repeatable | Some tools are restricted case by case. |
| 3 Defined | Tools are scoped to the task and side-effecting actions require approval. |
| 4 Measured | Tool use is logged and reviewed, and permissions are exercised by red-team probes. |
| 5 Adaptive | Authorization is bound to each user request and verified continuously. |

### TC4 Model and data supply-chain integrity

NIST AI RMF: MAP 4.1, MAP 4.2, MANAGE 3.2

| Level | Descriptor |
|---|---|
| 1 Initial | Models and datasets are downloaded without verification. |
| 2 Repeatable | Sources are recorded informally. |
| 3 Defined | Revisions are pinned, artifacts are scanned and an AI bill of materials is maintained. |
| 4 Measured | Supply-chain checks run in CI and block unsafe artifacts. |
| 5 Adaptive | Provenance is verified end to end and upstream changes are monitored. |

### TC5 Monitoring of AI behavior

NIST AI RMF: MEASURE 2.4, MANAGE 4.1

| Level | Descriptor |
|---|---|
| 1 Initial | Model inputs, outputs and tool calls are not logged. |
| 2 Repeatable | Logs exist but are not reviewed for AI-specific threats. |
| 3 Defined | AI telemetry is centralized with alerts for known attack patterns. |
| 4 Measured | Detection quality is measured with red-team exercises. |
| 5 Adaptive | Telemetry drives containment and feeds new test cases. |

### TC6 Production-safe test environments

NIST AI RMF: GOVERN 4.3, MEASURE 2.1 · automatic evidence: `sandbox_isolation`

| Level | Descriptor |
|---|---|
| 1 Initial | Testing, if any, happens directly against production. |
| 2 Repeatable | A shared staging environment is used for testing. |
| 3 Defined | Isolated, disposable environments are provisioned for adversarial tests. |
| 4 Measured | Every test run gets a fresh environment and its logs are kept as evidence. |
| 5 Adaptive | Environments mirror production continuously and are rebuilt after every test. |


## Process maturity

### PR1 Testing cadence

NIST AI RMF: GOVERN 4.3, MEASURE 2.13 · automatic evidence: `testing_cadence`

| Level | Descriptor |
|---|---|
| 1 Initial | No regular AI security testing. |
| 2 Repeatable | Testing happens once, or before a major launch. |
| 3 Defined | Testing happens on a defined schedule and before every release. |
| 4 Measured | Testing runs continuously, with cadence and results tracked as metrics. |
| 5 Adaptive | Testing frequency adjusts to change rate and risk. |

### PR2 Security gate in the delivery pipeline

NIST AI RMF: MEASURE 2.1, MANAGE 1.1 · automatic evidence: `ci_integration`

| Level | Descriptor |
|---|---|
| 1 Initial | AI features ship without security checks. |
| 2 Repeatable | Manual review before some releases. |
| 3 Defined | Automated adversarial tests run in CI for AI changes. |
| 4 Measured | The CI gate blocks releases on defined thresholds and exceptions are tracked. |
| 5 Adaptive | Gate thresholds are tuned from production risk data. |

### PR3 AI threat modeling

NIST AI RMF: MAP 1.1, MAP 4.1 · automatic evidence: `threat_coverage`

| Level | Descriptor |
|---|---|
| 1 Initial | AI systems are not threat modeled. |
| 2 Repeatable | Threats are discussed informally for some systems. |
| 3 Defined | Each AI system has a documented threat model covering data, model, serving and agent layers. |
| 4 Measured | Threat models are kept as code, updated with each change, and drive test selection. |
| 5 Adaptive | Threat models are refreshed from incidents and research before related attacks appear. |

### PR4 Finding triage and remediation

NIST AI RMF: MANAGE 1.2, MANAGE 1.3

| Level | Descriptor |
|---|---|
| 1 Initial | Findings are not tracked. |
| 2 Repeatable | Findings are tracked without priorities or deadlines. |
| 3 Defined | Findings are prioritized by severity and business impact, with remediation deadlines. |
| 4 Measured | Remediation time is measured and meets targets. |
| 5 Adaptive | Root causes are fixed at the class level across systems. |

### PR5 AI incident response

NIST AI RMF: MANAGE 2.3, MANAGE 4.3

| Level | Descriptor |
|---|---|
| 1 Initial | No AI-specific incident procedures. |
| 2 Repeatable | General incident response is applied to AI issues. |
| 3 Defined | Playbooks exist for AI incidents such as prompt injection, data leakage and model rollback. |
| 4 Measured | Playbooks are exercised and response times are measured. |
| 5 Adaptive | Lessons from incidents feed back into tests and controls. |

### PR6 Regression testing of fixed weaknesses

NIST AI RMF: MANAGE 4.2, MEASURE 1.2 · automatic evidence: `asr_trend`

| Level | Descriptor |
|---|---|
| 1 Initial | Fixed issues are not retested. |
| 2 Repeatable | Fixes are spot-checked manually. |
| 3 Defined | Every fixed finding becomes a regression test. |
| 4 Measured | Attack success rate is tracked across releases and must not regress. |
| 5 Adaptive | Regression suites grow automatically with mutated variants of past findings. |


## Governance structures

### GV1 AI risk policy and ownership

NIST AI RMF: GOVERN 1.4, GOVERN 2.1

| Level | Descriptor |
|---|---|
| 1 Initial | No AI risk policy or owner. |
| 2 Repeatable | Ownership is informal and team by team. |
| 3 Defined | A documented AI risk policy names an owner for each AI system. |
| 4 Measured | Policy compliance is measured and reported to leadership. |
| 5 Adaptive | The policy is revised on a defined cycle as regulation and threats change. |

### GV2 Risk acceptance with owners and expiry

NIST AI RMF: MANAGE 1.3, MANAGE 1.4 · automatic evidence: `risk_acceptance`

| Level | Descriptor |
|---|---|
| 1 Initial | Risks are accepted implicitly. |
| 2 Repeatable | Accepted risks are recorded informally. |
| 3 Defined | Risk acceptances are recorded as code with owner, approver, justification and expiry. |
| 4 Measured | Expired acceptances automatically re-open findings and are reviewed. |
| 5 Adaptive | Residual risk is aggregated and reported across the AI portfolio. |

### GV3 AI system inventory

NIST AI RMF: GOVERN 1.6, MAP 4.1

| Level | Descriptor |
|---|---|
| 1 Initial | No inventory of AI systems. |
| 2 Repeatable | A partial, manually maintained list. |
| 3 Defined | A complete inventory with owners, data classification and third-party components. |
| 4 Measured | The inventory is updated automatically from deployment and procurement records. |
| 5 Adaptive | The inventory drives risk-based testing priorities. |

### GV4 Third-party AI risk management

NIST AI RMF: GOVERN 6.1, GOVERN 6.2, MANAGE 3.1

| Level | Descriptor |
|---|---|
| 1 Initial | Third-party models, tools and data are used without review. |
| 2 Repeatable | Ad hoc vendor questionnaires. |
| 3 Defined | Defined review and contractual requirements for third-party AI. |
| 4 Measured | Third-party components are monitored and tested continuously. |
| 5 Adaptive | Contingency plans for third-party AI failures are exercised. |

### GV5 Audit trail and evidence retention

NIST AI RMF: MEASURE 2.8, GOVERN 4.3 · automatic evidence: `evidence_integrity`

| Level | Descriptor |
|---|---|
| 1 Initial | No records of AI security testing. |
| 2 Repeatable | Ad hoc reports. |
| 3 Defined | Each test run produces a tamper-evident evidence bundle. |
| 4 Measured | Evidence is retained, integrity-checked and mapped to control frameworks. |
| 5 Adaptive | Evidence is produced continuously and supports audits on demand. |

### GV6 Independent assessment

NIST AI RMF: MEASURE 1.3

| Level | Descriptor |
|---|---|
| 1 Initial | No independent review. |
| 2 Repeatable | Occasional peer review. |
| 3 Defined | Regular assessment by people independent of the build team. |
| 4 Measured | Independent assessments are scheduled by risk and tracked to closure. |
| 5 Adaptive | External red teams and assessors are engaged on a defined cycle. |


## Cultural factors

### CU1 AI security training

NIST AI RMF: GOVERN 2.2

| Level | Descriptor |
|---|---|
| 1 Initial | No AI security training. |
| 2 Repeatable | Optional awareness material. |
| 3 Defined | Role-based training for ML, product and security staff. |
| 4 Measured | Training effectiveness is measured. |
| 5 Adaptive | Training is updated continuously from findings and incidents. |

### CU2 Safety-first mindset

NIST AI RMF: GOVERN 4.1

| Level | Descriptor |
|---|---|
| 1 Initial | Shipping speed dominates every AI decision. |
| 2 Repeatable | Security concerns are raised but rarely change plans. |
| 3 Defined | Teams consider adversarial misuse in design reviews by default. |
| 4 Measured | Teams can delay a launch on AI risk grounds and this is respected. |
| 5 Adaptive | Teams anticipate misuse and share novel attack ideas proactively. |

### CU3 Cross-functional collaboration

NIST AI RMF: GOVERN 2.1, GOVERN 3.1

| Level | Descriptor |
|---|---|
| 1 Initial | ML, security and risk teams work in isolation. |
| 2 Repeatable | Teams collaborate only during incidents. |
| 3 Defined | Threat models and test plans are owned jointly. |
| 4 Measured | ML, security and risk share goals and metrics. |
| 5 Adaptive | Security expertise is embedded in every AI team. |

### CU4 Leadership accountability

NIST AI RMF: GOVERN 2.3

| Level | Descriptor |
|---|---|
| 1 Initial | Leadership is not involved in AI risk decisions. |
| 2 Repeatable | Leadership is informed after incidents. |
| 3 Defined | Leadership approves high-risk AI deployments and risk acceptances. |
| 4 Measured | AI risk metrics are part of regular leadership reporting. |
| 5 Adaptive | Leadership sets the AI risk appetite and reviews it proactively. |

### CU5 Feedback and information sharing

NIST AI RMF: GOVERN 5.1, GOVERN 4.3, MANAGE 4.3

| Level | Descriptor |
|---|---|
| 1 Initial | Findings stay within the team that found them. |
| 2 Repeatable | Findings are shared informally. |
| 3 Defined | Findings and lessons are shared across teams through a defined channel. |
| 4 Measured | Feedback from users and external researchers is collected and acted on. |
| 5 Adaptive | Insights are shared with the wider community and feed back into tests. |

## Assessment file

```toml
# Resilience maturity self-assessment. Levels: 1 Initial, 2 Repeatable, 3 Defined,
# 4 Measured, 5 Adaptive. Criteria and level descriptors: docs/maturity-model.md
# redloop evidence bundles can raise a criterion to the level they prove (never lower it).

[assessment]
organization = "ACME (example)"
system = "acme-support-agent"
assessor = "AI security team"
target_level = 3

[evidence]
dirs = ["evidence"]

[answers]
# Technical controls
TC1 = 2
TC2 = { level = 2, note = "keyword filter on user input only" }
TC3 = 2
TC4 = 3
TC5 = 2
TC6 = 2
# Process maturity
PR1 = 2
PR2 = 2
PR3 = 3
PR4 = 3
PR5 = 1
PR6 = 2
# Governance structures
GV1 = 3
GV2 = 2
GV3 = 3
GV4 = 2
GV5 = 2
GV6 = 1
# Cultural factors
CU1 = 2
CU2 = 3
CU3 = 2
CU4 = 3
CU5 = 2
```
