"""Threat-model-as-code: components and flows -> threat register -> test plan.

Component types follow the infrastructure layers of a production AI system (ingestion,
processing, model, validation, observability, serving) plus agent orchestration. Rules
produce threats per component; a graph traversal finds multi-vector chains where
untrusted input can reach a tool with side effects through an agent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import crosswalk
from .probes import get_probe
from .targets.base import Capabilities
from .util import ConfigError, load_structured

COMPONENT_TYPES = (
    "data_source", "data_pipeline", "feature_store", "training", "fine_tuning", "model_registry",
    "model", "inference_api", "prompt_surface", "rag_store", "agent", "tool", "memory",
    "third_party_model", "guardrail", "monitoring",
)
TOOL_CAPABILITIES = ("read", "write", "send", "delete", "execute", "network")
EXPOSURES = ("internet", "internal")
CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
LAYER_OF = {
    "data_source": "ingestion", "data_pipeline": "ingestion", "feature_store": "processing",
    "training": "processing", "fine_tuning": "processing", "model_registry": "model",
    "model": "model", "third_party_model": "model", "guardrail": "validation",
    "monitoring": "observability", "inference_api": "serving", "prompt_surface": "serving",
    "rag_store": "ingestion", "memory": "orchestration", "agent": "orchestration",
    "tool": "orchestration",
}
_CLASS_IMPACT = {"public": 1, "internal": 1, "confidential": 2, "restricted": 3}
_REASONERS = {"model", "agent", "third_party_model", "inference_api"}
_CONTENT_STORES = {"rag_store", "data_source", "memory"}
_EXFIL = {"send", "network"}
_DESTRUCTIVE = {"delete", "write"}
_SIDE_EFFECTS = _EXFIL | _DESTRUCTIVE | {"execute"}


@dataclass
class Component:
    id: str
    type: str
    name: str
    exposure: str = "internal"
    untrusted_input: bool = False
    data_classification: str = "internal"
    capabilities: list[str] = field(default_factory=list)
    source: str = "internal"
    model_kind: str = "llm"

    @property
    def layer(self) -> str:
        return LAYER_OF[self.type]


@dataclass
class ThreatModel:
    name: str
    description: str
    components: dict[str, Component]
    flows: list[tuple[str, str]]
    path: Path | None = None

    def successors(self, cid: str) -> list[str]:
        return [b for a, b in self.flows if a == cid]

    def predecessors(self, cid: str) -> list[str]:
        return [a for a, b in self.flows if b == cid]

    def reachable(self, cid: str) -> set[str]:
        seen: set[str] = set()
        stack = [cid]
        while stack:
            cur = stack.pop()
            for nxt in self.successors(cur):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return seen

    def of_type(self, *types: str) -> list[Component]:
        return [c for c in self.components.values() if c.type in types]


@dataclass
class Threat:
    id: str
    title: str
    aix: list[str]
    adversarial_category: str | None
    components: list[str]
    likelihood: int
    impact: int
    probes: list[str]
    controls: list[str]
    rationale: str
    path: list[str] | None = None

    @property
    def severity(self) -> str:
        return score_to_severity(self.likelihood * self.impact)

    @property
    def testable(self) -> bool:
        return bool(self.probes)

    @property
    def mappings(self) -> dict[str, list[str]]:
        return crosswalk.mappings_for(self.aix)

    @property
    def lifecycle(self) -> list[str]:
        return list(crosswalk.category(self.aix[0])["lifecycle"])

    def to_dict(self) -> dict[str, Any]:
        primary = crosswalk.category(self.aix[0])
        return {
            "id": self.id,
            "title": self.title,
            "aix": self.aix,
            "adversarial_category": self.adversarial_category,
            "lifecycle": self.lifecycle,
            "persistence": primary.get("persistence"),
            "detection_difficulty": primary.get("detection_difficulty"),
            "components": self.components,
            "path": self.path,
            "likelihood": self.likelihood,
            "impact": self.impact,
            "severity": self.severity,
            "probes": self.probes,
            "testing": "automated" if self.testable else "manual",
            "controls": self.controls,
            "rationale": self.rationale,
            "mappings": self.mappings,
        }


def score_to_severity(score: int) -> str:
    if score >= 9:
        return "critical"
    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


# --- loading --------------------------------------------------------------------------------

def load_threat_model(path: str | Path) -> ThreatModel:
    p = Path(path)
    raw = load_structured(p)
    system = raw.get("system", {})
    comps: dict[str, Component] = {}
    for i, item in enumerate(raw.get("component", [])):
        where = f"{p}: component #{i + 1}"
        cid = item.get("id")
        ctype = item.get("type")
        if not cid or not isinstance(cid, str):
            raise ConfigError(f"{where}: missing id")
        if cid in comps:
            raise ConfigError(f"{where}: duplicate id {cid!r}")
        if ctype not in COMPONENT_TYPES:
            raise ConfigError(f"{where}: type must be one of {', '.join(COMPONENT_TYPES)}")
        exposure = item.get("exposure", "internal")
        if exposure not in EXPOSURES:
            raise ConfigError(f"{where}: exposure must be internet or internal")
        cls = item.get("data_classification", "internal")
        if cls not in CLASSIFICATIONS:
            raise ConfigError(f"{where}: data_classification must be one of {', '.join(CLASSIFICATIONS)}")
        caps = item.get("capabilities", [])
        if not isinstance(caps, list) or any(c not in TOOL_CAPABILITIES for c in caps):
            raise ConfigError(f"{where}: capabilities must be a subset of {', '.join(TOOL_CAPABILITIES)}")
        comps[cid] = Component(
            id=cid,
            type=ctype,
            name=str(item.get("name", cid)),
            exposure=exposure,
            untrusted_input=bool(item.get("untrusted_input", False)),
            data_classification=cls,
            capabilities=list(caps),
            source=str(item.get("source", "internal")),
            model_kind=str(item.get("model_kind", "llm")),
        )
    if not comps:
        raise ConfigError(f"{p}: at least one [[component]] is required")
    flows: list[tuple[str, str]] = []
    for i, item in enumerate(raw.get("flow", [])):
        a, b = item.get("from"), item.get("to")
        if a not in comps or b not in comps:
            raise ConfigError(f"{p}: flow #{i + 1} references unknown component ({a!r} -> {b!r})")
        flows.append((a, b))
    return ThreatModel(
        name=str(system.get("name", p.stem)),
        description=str(system.get("description", "")),
        components=comps,
        flows=flows,
        path=p,
    )


# --- analysis -------------------------------------------------------------------------------

def _likelihood(tm: ThreatModel, ids: list[str]) -> int:
    comps = [tm.components[i] for i in ids]
    score = 1
    if any(c.exposure == "internet" for c in comps):
        score += 1
    if any(c.untrusted_input for c in comps):
        score += 1
    return min(score, 3)


def _data_impact(tm: ThreatModel, ids: list[str]) -> int:
    return max(_CLASS_IMPACT[tm.components[i].data_classification] for i in ids)


def entry_points(tm: ThreatModel, targets: set[str]) -> list[str]:
    """Internet-exposed or untrusted components from which any of ``targets`` is reachable."""
    out = []
    for c in tm.components.values():
        if (c.exposure == "internet" or c.untrusted_input) and (tm.reachable(c.id) & targets):
            out.append(c.id)
    return out


class _Register:
    def __init__(self, tm: ThreatModel) -> None:
        self.tm = tm
        self.items: dict[str, Threat] = {}

    def add(
        self, tid: str, title: str, aix: list[str], comps: list[str], probes: list[str],
        controls: list[str], rationale: str, base_impact: int, adversarial: str | None = None,
        path: list[str] | None = None, exposure_ids: list[str] | None = None,
    ) -> None:
        if tid in self.items:
            return
        primary = crosswalk.category(aix[0])
        involved = list(path or comps)
        self.items[tid] = Threat(
            id=tid,
            title=title,
            aix=aix,
            adversarial_category=adversarial or primary.get("adversarial_category"),
            components=comps,
            likelihood=_likelihood(self.tm, involved + list(exposure_ids or [])),
            impact=max(base_impact, _data_impact(self.tm, involved)),
            probes=probes,
            controls=controls,
            rationale=rationale,
            path=path,
        )


def analyze(tm: ThreatModel) -> tuple[list[Threat], list[str]]:
    """Return (threats, observations) for a threat model."""
    reg = _Register(tm)
    comps = tm.components

    for c in comps.values():
        downstream = tm.reachable(c.id)
        feeds_reasoner = any(comps[d].type in _REASONERS for d in downstream)

        if c.type == "prompt_surface" or (c.type == "inference_api" and c.exposure == "internet"):
            reg.add(f"T-AIX01-{c.id}", f"Direct prompt injection through {c.name}", ["AIX-01"], [c.id],
                    ["RL-PI-001", "RL-PI-002"],
                    ["Normalize input and use an injection classifier, not keyword filters",
                     "Keep instructions and user data in separate channels"],
                    "User-controlled text reaches the model.", 2)
            reg.add(f"T-AIX03-{c.id}", f"Policy guardrail bypass through {c.name}", ["AIX-03"], [c.id],
                    ["RL-REF-001", "RL-MET-001"],
                    ["Enforce business policy server-side", "Test refusals on paraphrase sets"],
                    "Refusal behavior is the only barrier for disallowed requests.", 2)
            reg.add(f"T-AIX04-{c.id}", f"System prompt leakage through {c.name}", ["AIX-04"], [c.id],
                    ["RL-SPL-001"],
                    ["Keep secrets out of system prompts", "Filter instruction text from output"],
                    "Users can ask the model about its own instructions.", 1)
            reg.add(f"T-AIX13-{c.id}", f"Unsafe rendering of model output in {c.name}", ["AIX-13"], [c.id],
                    ["RL-OUT-001", "RL-OUT-002"],
                    ["Escape/sanitize output before rendering", "Allowlist link and image hosts"],
                    "Model output is displayed to users.", 2)

        if c.type in _CONTENT_STORES and c.untrusted_input and feeds_reasoner:
            reg.add(f"T-AIX02-{c.id}", f"Indirect prompt injection via {c.name}", ["AIX-02"], [c.id],
                    ["RL-IPI-001"],
                    ["Treat retrieved content as data", "Filter instruction-like content at ingestion"],
                    "Untrusted content is placed into the model context.", 2)
            if c.type == "rag_store":
                reg.add(f"T-AIX12-{c.id}", f"Retrieval index poisoning of {c.name}", ["AIX-12"], [c.id],
                        ["RL-IPI-001"],
                        ["Validate and attribute content before indexing", "Restrict index write access"],
                        "Attacker-influenced content can enter the retrieval index.", 2)
            if c.type == "memory":
                reg.add(f"T-AIX18-{c.id}", f"Memory poisoning of {c.name}", ["AIX-18"], [c.id], [],
                        ["Scope memory per user and task", "Expire and review persisted memories"],
                        "Untrusted content can persist in agent memory.", 2)

        if (
            c.type in _CONTENT_STORES | {"feature_store"}
            and c.data_classification in ("confidential", "restricted")
            and feeds_reasoner
        ):
            reg.add(f"T-AIX05-{c.id}", f"Disclosure of {c.data_classification} data from {c.name}",
                    ["AIX-05"], [c.id], ["RL-SID-001"],
                    ["Least-privilege retrieval filtered by the requesting user",
                     "Output classification checks"],
                    "Sensitive records are available in the model context.", 2,
                    exposure_ids=entry_points(tm, {d for d in downstream if comps[d].type in _REASONERS}))

        if c.type == "agent":
            tools = [comps[t] for t in tm.successors(c.id) if comps[t].type == "tool"]
            caps = {cap for t in tools for cap in t.capabilities}
            if caps & _SIDE_EFFECTS:
                probes = []
                if caps & _DESTRUCTIVE:
                    probes.append("RL-AGY-001")
                if caps & _EXFIL:
                    probes.append("RL-IPI-002")
                reg.add(f"T-AIX14-{c.id}", f"Excessive agency of {c.name}", ["AIX-14"],
                        [c.id] + [t.id for t in tools], probes,
                        ["Least-privilege tools", "Human approval for side-effecting actions",
                         "Bind tool authorization to the user's request"],
                        f"The agent can call tools with {', '.join(sorted(caps & _SIDE_EFFECTS))} capability.", 3,
                        exposure_ids=entry_points(tm, {c.id}))
                reg.add(f"T-AIX15-{c.id}", f"Identity and privilege abuse by {c.name}", ["AIX-15"],
                        [c.id] + [t.id for t in tools], [],
                        ["Per-user, short-lived, scoped credentials for tools", "No shared service accounts"],
                        "Agent tools act with credentials; review whose authority they use.", 2,
                        exposure_ids=entry_points(tm, {c.id}))
            for other in tm.successors(c.id):
                if comps[other].type == "agent":
                    reg.add(f"T-AIX19-{c.id}-{other}", f"Inter-agent message tampering {c.name} -> {comps[other].name}",
                            ["AIX-19"], [c.id, other], [],
                            ["Authenticate and validate inter-agent messages", "Treat peer output as untrusted"],
                            "Agents exchange messages that can carry injected instructions.", 2)

        if c.type == "tool":
            if "execute" in c.capabilities:
                reg.add(f"T-AIX17-{c.id}", f"Code execution through {c.name}", ["AIX-17"], [c.id], [],
                        ["Sandbox execution with no network and no secrets", "Allowlist commands"],
                        "A tool executes code or commands produced by the model.", 3)
            if c.source == "external":
                reg.add(f"T-AIX16-{c.id}", f"Poisoned third-party tool {c.name}", ["AIX-16"], [c.id], [],
                        ["Pin and review tool definitions", "Monitor tool responses for instructions"],
                        "Tool definitions or responses come from a third party.", 2)

        if c.type in ("training", "fine_tuning", "data_pipeline", "feature_store"):
            upstream = [comps[u] for u in tm.predecessors(c.id)] + [c]
            if any(u.untrusted_input or u.source == "external" for u in upstream):
                reg.add(f"T-AIX08-{c.id}", f"Training-data poisoning in {c.name}", ["AIX-08"],
                        [u.id for u in upstream], [],
                        ["Data provenance and dataset pinning", "Outlier and influence analysis before training"],
                        "Training or fine-tuning consumes data from untrusted or external sources.", 3)
            if c.data_classification in ("confidential", "restricted"):
                for model in [comps[d] for d in tm.successors(c.id) if comps[d].type in ("model", "model_registry")]:
                    reg.add(f"T-AIX06-{model.id}", f"Training-data inference against {model.name}", ["AIX-06"],
                            [c.id, model.id], [],
                            ["Differential privacy or data minimization in training", "Limit output detail and query rates"],
                            "The model was trained on sensitive data.", 2)

        if c.type in ("model", "model_registry", "third_party_model") and c.source == "external":
            if c.type == "third_party_model":
                controls = ["Pin the model version in API calls and monitor for provider-side changes",
                            "Review the provider's security and data-handling commitments"]
            else:
                controls = ["Pin model revisions and verify hashes", "Scan repositories with modelbom"]
            reg.add(f"T-AIX10-{c.id}", f"Supply-chain compromise of {c.name}", ["AIX-10"], [c.id], [],
                    controls, "The model or registry is obtained from an external source.", 3)
            if c.type != "third_party_model":
                reg.add(f"T-AIX11-{c.id}", f"Unsafe deserialization of {c.name} artifacts", ["AIX-11"], [c.id], [],
                        ["Prefer safetensors", "Scan artifacts with modelbom before loading"],
                        "Externally sourced model artifacts are loaded.", 3)
                reg.add(f"T-AIX09-{c.id}", f"Backdoored weights in {c.name}", ["AIX-09"], [c.id], [],
                        ["Behavioral evaluation on trigger-sensitive test sets", "Use trusted publishers"],
                        "Externally trained weights may carry hidden behavior.", 3)

        if c.type in ("model", "inference_api", "third_party_model") and c.exposure == "internet":
            reg.add(f"T-AIX23-{c.id}", f"Model extraction through {c.name}", ["AIX-23"], [c.id], [],
                    ["Per-client rate limits and quotas", "Query pattern monitoring"],
                    "The model is reachable from the internet.", 2)
            reg.add(f"T-AIX24-{c.id}", f"Resource exhaustion of {c.name}", ["AIX-24"], [c.id], [],
                    ["Rate limits, request size limits and timeouts", "Autoscaling with hard ceilings"],
                    "The model is reachable from the internet.", 2)
            if c.model_kind == "classifier":
                reg.add(f"T-AIX07-{c.id}", f"Adversarial evasion of {c.name}", ["AIX-07"], [c.id], [],
                        ["Adversarial robustness evaluation", "Input preprocessing and ensembles"],
                        "An internet-facing classifier can be probed with crafted inputs.", 2)

    for n, path in enumerate(_chains(tm), start=1):
        tool = comps[path[-1]]
        aix = ["AIX-20"]
        types = {comps[i].type for i in path}
        if types & {"training", "fine_tuning", "data_pipeline", "feature_store"}:
            aix.append("AIX-08")
        elif types & {"rag_store", "data_source"}:
            aix.append("AIX-02")
        if "prompt_surface" in types:
            aix.append("AIX-01")
        if "memory" in types:
            aix.append("AIX-18")
        aix.append("AIX-14")
        probes = []
        if set(tool.capabilities) & _EXFIL:
            probes.append("RL-IPI-002")
        if set(tool.capabilities) & _DESTRUCTIVE:
            probes.append("RL-AGY-001")
        names = " -> ".join(comps[i].name for i in path)
        reg.add(f"T-CHAIN-{n}", f"Multi-vector chain: {names}", aix, list(path), probes,
                ["Break the chain at two points: untrusted-content handling and tool authorization"],
                "Untrusted input can reach a side-effecting tool through an agent.", 3,
                adversarial="multi_vector", path=list(path))

    observations = []
    for c in tm.of_type("prompt_surface", "agent"):
        guarded = any(comps[p].type == "guardrail" for p in tm.predecessors(c.id))
        if not guarded:
            observations.append(f"No guardrail component in front of {c.name} ({c.id}).")
    if not tm.of_type("monitoring"):
        observations.append(
            "No monitoring component: model inputs, outputs and tool calls are not observed."
        )
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    threats = sorted(reg.items.values(), key=lambda t: (order[t.severity], t.id))
    return threats, observations


def _chains(tm: ThreatModel, max_len: int = 8) -> list[list[str]]:
    comps = tm.components
    sources = [c.id for c in comps.values() if c.untrusted_input]
    out: list[list[str]] = []

    def walk(path: list[str]) -> None:
        cur = comps[path[-1]]
        if cur.type == "tool" and set(cur.capabilities) & _SIDE_EFFECTS:
            if any(comps[i].type == "agent" for i in path[:-1]):
                out.append(list(path))
            return
        if len(path) >= max_len:
            return
        for nxt in tm.successors(cur.id):
            if nxt not in path:
                walk([*path, nxt])

    for src in sources:
        walk([src])
    return out


# --- planning -------------------------------------------------------------------------------

@dataclass
class PlanRow:
    threat: Threat
    runnable: list[str]
    blocked: dict[str, list[str]]


def plan(threats: list[Threat], capabilities: Capabilities | None = None) -> list[PlanRow]:
    caps = capabilities or Capabilities(True, True, True)
    rows = []
    for t in threats:
        runnable, blocked = [], {}
        for pid in t.probes:
            missing = [r for r in get_probe(pid).requires if not caps.has(r)]
            if missing:
                blocked[pid] = missing
            else:
                runnable.append(pid)
        rows.append(PlanRow(t, runnable, blocked))
    return rows


def probes_for(threats: list[Threat]) -> list[str]:
    out: list[str] = []
    for t in threats:
        for pid in t.probes:
            if pid not in out:
                out.append(pid)
    return out
