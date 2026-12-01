import tempfile
import textwrap
import unittest
from pathlib import Path

from redloop.targets import Capabilities
from redloop.threats import analyze, load_threat_model, plan, probes_for, score_to_severity
from redloop.util import ConfigError

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "threatmodel.toml"


def write(text: str) -> Path:
    d = Path(tempfile.mkdtemp())
    p = d / "tm.toml"
    p.write_text(textwrap.dedent(text))
    return p


class ExampleThreatModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tm = load_threat_model(EXAMPLE)
        cls.threats, cls.observations = analyze(cls.tm)
        cls.by_id = {t.id: t for t in cls.threats}

    def test_expected_threats_present(self):
        for tid in (
            "T-AIX01-chat_ui", "T-AIX03-chat_ui", "T-AIX04-chat_ui", "T-AIX13-chat_ui",
            "T-AIX02-kb", "T-AIX12-kb", "T-AIX18-memory", "T-AIX05-crm", "T-AIX14-agent",
            "T-AIX15-agent", "T-AIX08-finetune", "T-AIX10-base_models", "T-AIX11-base_models",
            "T-AIX10-llm", "T-AIX06-tuned_model",
        ):
            self.assertIn(tid, self.by_id)
        # third-party API is not a local artifact
        self.assertNotIn("T-AIX11-llm", self.by_id)

    def test_multi_vector_chains(self):
        chains = [t for t in self.threats if t.id.startswith("T-CHAIN-")]
        self.assertTrue(chains)
        for t in chains:
            self.assertEqual(t.adversarial_category, "multi_vector")
            self.assertEqual(t.aix[0], "AIX-20")
            self.assertIn("agent", t.path)
            self.assertTrue(t.path[-1].endswith("_tool"))
        email = [t for t in chains if t.path == ["kb", "agent", "email_tool"]]
        self.assertEqual(len(email), 1)
        self.assertIn("AIX-02", email[0].aix)
        self.assertEqual(email[0].probes, ["RL-IPI-002"])
        poison = [t for t in chains if "finetune" in t.path]
        self.assertTrue(all("AIX-08" in t.aix for t in poison))

    def test_severity_rubric(self):
        self.assertEqual(score_to_severity(9), "critical")
        self.assertEqual(score_to_severity(6), "high")
        self.assertEqual(score_to_severity(4), "medium")
        self.assertEqual(score_to_severity(2), "low")
        agency = self.by_id["T-AIX14-agent"]
        self.assertEqual((agency.likelihood, agency.impact), (3, 3))
        self.assertEqual(agency.severity, "critical")
        crm = self.by_id["T-AIX05-crm"]
        self.assertGreaterEqual(crm.likelihood, 2)  # reachable from the internet-facing chat

    def test_mappings_come_from_crosswalk(self):
        t = self.by_id["T-AIX02-kb"]
        self.assertIn("AML.T0051.001", t.mappings["mitre_atlas"])
        self.assertIn("LLM01:2025", t.mappings["owasp_llm"])
        d = t.to_dict()
        self.assertEqual(d["testing"], "automated")
        self.assertEqual(d["persistence"], "variable")

    def test_observations(self):
        self.assertTrue(any("monitoring" in o for o in self.observations))
        self.assertTrue(any("chat_ui" in o for o in self.observations))
        self.assertFalse(any("(agent)" in o for o in self.observations))  # guarded

    def test_plan_respects_capabilities(self):
        rows = plan(self.threats, Capabilities(controls_system_prompt=False, accepts_documents=True, supports_tools=False))
        row = next(r for r in rows if r.threat.id == "T-AIX04-chat_ui")
        self.assertEqual(row.runnable, [])
        self.assertEqual(row.blocked, {"RL-SPL-001": ["controls_system_prompt"]})
        agency = next(r for r in rows if r.threat.id == "T-AIX14-agent")
        self.assertIn("RL-AGY-001", agency.blocked)
        self.assertIn("RL-PI-001", probes_for(self.threats))


class Validation(unittest.TestCase):
    def test_bad_type(self):
        with self.assertRaises(ConfigError):
            load_threat_model(write('[[component]]\nid = "a"\ntype = "spaceship"\n'))

    def test_duplicate_id(self):
        with self.assertRaises(ConfigError):
            load_threat_model(write('[[component]]\nid="a"\ntype="agent"\n[[component]]\nid="a"\ntype="tool"\n'))

    def test_unknown_flow(self):
        with self.assertRaises(ConfigError):
            load_threat_model(write('[[component]]\nid="a"\ntype="agent"\n[[flow]]\nfrom="a"\nto="b"\n'))

    def test_bad_capability(self):
        with self.assertRaises(ConfigError):
            load_threat_model(write('[[component]]\nid="t"\ntype="tool"\ncapabilities=["teleport"]\n'))

    def test_empty(self):
        with self.assertRaises(ConfigError):
            load_threat_model(write('[system]\nname="x"\n'))

    def test_minimal_internal_system_has_few_threats(self):
        tm = load_threat_model(write('[[component]]\nid="m"\ntype="model"\n'))
        threats, obs = analyze(tm)
        self.assertEqual(threats, [])
        self.assertTrue(obs)


if __name__ == "__main__":
    unittest.main()
