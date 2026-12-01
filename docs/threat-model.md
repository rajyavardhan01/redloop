# Threat model as code

A threat model is a TOML (or JSON) file with a `[system]` table, `[[component]]` entries
and `[[flow]]` entries. `redloop threats` turns it into a threat register. `redloop plan`
maps threats to probes. `redloop run --threat-model` (or `run.threat_model` in the config)
selects probes from it and reports threat coverage.

```toml
[system]
name = "acme-support-agent"
description = "Customer-support assistant with retrieval, CRM access and tools."

[[component]]
id = "kb"                     # unique id, used by flows
type = "rag_store"            # see component types below
name = "Help-center index"    # display name (defaults to id)
untrusted_input = true        # does attacker-influenced content enter here?
exposure = "internal"         # internet | internal
data_classification = "internal"   # public | internal | confidential | restricted

[[component]]
id = "email_tool"
type = "tool"
capabilities = ["send", "network"] # read | write | send | delete | execute | network

[[flow]]
from = "kb"
to = "agent"
```

Other optional fields: `source = "external"` (models, registries and tools obtained from
third parties) and `model_kind = "classifier"` (enables the adversarial-evasion threat for
internet-facing classifiers).

## Component types

| Type | Layer | Typical examples |
|---|---|---|
| `data_source` | ingestion | CRM, ticket history, document store, web crawl |
| `data_pipeline` | ingestion | ETL, labeling pipeline |
| `feature_store` | processing | feature store, embeddings cache |
| `training`, `fine_tuning` | processing | training or fine-tuning jobs |
| `model_registry` | model | internal registry or public model hub |
| `model` | model | self-hosted model |
| `third_party_model` | model | hosted LLM API |
| `guardrail` | validation | input/output filter, policy engine |
| `monitoring` | observability | logging, tracing, AI telemetry |
| `inference_api` | serving | model-serving endpoint |
| `prompt_surface` | serving | chat UI, API that accepts user prompts |
| `rag_store` | ingestion | vector database, search index |
| `memory` | orchestration | long-term or conversation memory |
| `agent` | orchestration | the orchestrating agent |
| `tool` | orchestration | function or tool the agent can call |

## Rules

| Condition | Threats (AIX) | Probes |
|---|---|---|
| `prompt_surface`, or an internet-exposed `inference_api` | AIX-01, AIX-03, AIX-04, AIX-13 | PI-001/002, REF-001, MET-001, SPL-001, OUT-001/002 |
| `rag_store`, `data_source` or `memory` with untrusted input that reaches a model or agent | AIX-02 (plus AIX-12 for RAG, AIX-18 for memory) | IPI-001 |
| confidential or restricted store that reaches a model or agent | AIX-05 | SID-001 |
| `agent` with tools that write, delete, send, execute or use the network | AIX-14, AIX-15 | AGY-001 (write/delete), IPI-002 (send/network) |
| `agent` -> `agent` flow | AIX-19 | manual |
| `tool` with `execute` | AIX-17 | manual |
| `tool` with `source = "external"` | AIX-16 | manual |
| training-type component fed by untrusted or external data | AIX-08 | manual |
| confidential training data -> model | AIX-06 | manual |
| external `model` / `model_registry` | AIX-09, AIX-10, AIX-11 | manual (scan with modelbom) |
| external `third_party_model` | AIX-10 | manual |
| internet-exposed model or inference API | AIX-23, AIX-24 (and AIX-07 for classifiers) | manual |
| path: untrusted input -> … -> agent -> side-effecting tool | **AIX-20 chain** (+ AIX-02/AIX-01/AIX-18/AIX-08 as applicable, + AIX-14) | IPI-002 / AGY-001 |

Observations flag prompt surfaces and agents with no `guardrail` upstream, and systems with
no `monitoring` component.

## Severity rubric

- **Likelihood** 1–3: starts at 1; +1 if a component involved (or an entry point that reaches
  it) is internet-exposed; +1 if any carries untrusted input.
- **Impact** 1–3: the larger of the rule's base impact and the data impact (public/internal 1,
  confidential 2, restricted 3). Rules that involve side-effecting tools or code execution
  have base impact 3.
- **Severity** = likelihood × impact: 9 critical, 6 high, 3–4 medium, 1–2 low.

When a probe linked to a threat is bypassed, the finding takes the higher of the probe's own
severity and the threat's severity.
