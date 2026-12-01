import datetime as dt
import tempfile
import unittest
from pathlib import Path

from redloop import crosswalk
from redloop.evidence import BundleInfo, write_bundle
from redloop.maturity import (
    assess,
    criteria_index,
    evidence_levels,
    load_assessment,
    model,
    render_markdown,
    render_text,
)
from redloop.probes import PROBES
from redloop.runner import Runner
from redloop.targets import MockTarget
from redloop.util import ConfigError

ROOT = Path(__file__).resolve().parents[1]
TODAY = dt.date(2026, 12, 1)


def all_answers(level: int) -> dict:
    return {cid: level for cid in criteria_index()}


class ModelDefinition(unittest.TestCase):
    def test_shape(self):
        m = model()
        self.assertEqual([lv["level"] for lv in m["levels"]], [1, 2, 3, 4, 5])
        self.assertEqual(len(m["dimensions"]), 4)
        for d in m["dimensions"]:
            self.assertTrue(5 <= len(d["criteria"]) <= 6, d["id"])
            for c in d["criteria"]:
                self.assertEqual(len(c["levels"]), 5, c["id"])
                self.assertTrue(c["nist_ai_rmf"])

    def test_nist_ids_exist(self):
        known = crosswalk.nist_ids()
        for c in criteria_index().values():
            for sub in c["nist_ai_rmf"]:
                self.assertIn(sub, known, c["id"])


class Scoring(unittest.TestCase):
    def test_uniform_answers(self):
        a = assess(all_answers(3), today=TODAY)
        self.assertEqual(a.overall, 3)
        self.assertTrue(all(d.level == 3 for d in a.dimensions))
        self.assertEqual(a.roadmap, [])

    def test_defaults_to_level_one(self):
        a = assess({}, today=TODAY)
        self.assertEqual(a.overall, 1)
        self.assertEqual(len(a.roadmap), len(criteria_index()))
        self.assertEqual(a.roadmap[0]["next_level"], 2)

    def test_cap_rule(self):
        answers = all_answers(5)
        answers["TC1"] = 1  # technical controls: mean (5*5+1)/6 = 4.33 -> floor 4, cap = 1 + 1 = 2
        a = assess(answers, today=TODAY)
        tech = next(d for d in a.dimensions if d.id == "technical_controls")
        self.assertEqual(tech.level, 2)
        self.assertTrue(tech.capped)
        self.assertEqual(a.weakest, "Technical controls")
        self.assertEqual(a.overall, 4)  # floor((2 + 5 + 5 + 5) / 4)

    def test_invalid_answers(self):
        with self.assertRaises(ConfigError):
            assess({"TC1": 7}, today=TODAY)
        with self.assertRaises(ConfigError):
            assess({"ZZ9": 2}, today=TODAY)
        with self.assertRaises(ConfigError):
            assess({}, target_level=9, today=TODAY)

    def test_dict_answer_with_note(self):
        a = assess({"TC2": {"level": 3, "note": "layered", "evidence": "doc.md"}}, today=TODAY)
        c = next(c for d in a.dimensions for c in d.criteria if c.id == "TC2")
        self.assertEqual((c.level, c.note, c.reference), (3, "layered", "doc.md"))


class EvidenceRaisesLevels(unittest.TestCase):
    def _bundle(self, started: str, **run) -> BundleInfo:
        base = {"started": started, "metrics": {"asr": 0.0, "probes_executed": 11, "by_aix": {}, "by_adversarial_category": {}}}
        base.update(run)
        return BundleInfo(Path("."), base, True)

    def test_cadence_ci_and_trend(self):
        bundles = [
            self._bundle("2026-11-01T00:00:00Z", ci=True, metrics={"asr": 0.5, "probes_executed": 11}),
            self._bundle("2026-11-10T00:00:00Z", ci=True, metrics={"asr": 0.2, "probes_executed": 11}),
            self._bundle("2026-11-20T00:00:00Z", ci=True, metrics={"asr": 0.0, "probes_executed": 11}),
        ]
        ev = evidence_levels(bundles, TODAY)
        self.assertEqual(ev["testing_cadence"][0], 3)
        self.assertEqual(ev["ci_integration"][0], 3)
        self.assertEqual(ev["asr_trend"][0], 4)
        self.assertEqual(ev["guardrail_effectiveness"][0], 4)
        self.assertEqual(ev["evidence_integrity"][0], 3)

    def test_old_runs_do_not_count_for_cadence(self):
        ev = evidence_levels([self._bundle("2025-01-01T00:00:00Z")], TODAY)
        self.assertEqual(ev["testing_cadence"][0], 1)

    def test_evidence_never_lowers_answers_and_caps_at_four(self):
        answers = all_answers(5)
        bundles = [self._bundle("2026-11-20T00:00:00Z", ci=True)]
        a = assess(answers, bundles, today=TODAY)
        self.assertTrue(all(c.level == 5 for d in a.dimensions for c in d.criteria))
        ev = evidence_levels(bundles * 20, TODAY)
        self.assertTrue(all(level <= 4 for level, _ in ev.values()))

    def test_real_bundle_with_threat_coverage(self):
        root = Path(tempfile.mkdtemp())
        from redloop.threats import analyze, load_threat_model

        threats, _ = analyze(load_threat_model(ROOT / "examples" / "threatmodel.toml"))
        runner = Runner(seed="m")
        target = MockTarget("hardened")
        runner.run(target, PROBES)
        write_bundle(root, runner.finish(target.describe(), threats=threats), environ={})
        a = load_assessment(None, [str(root)], today=dt.date.today())
        self.assertEqual(a.evidence_runs, 1)
        by_id = {c.id: c for d in a.dimensions for c in d.criteria}
        self.assertEqual(by_id["TC1"].evidence_level, 4)  # broad and measured against the threat model
        self.assertEqual(by_id["PR3"].evidence_level, 3)
        self.assertEqual(by_id["GV5"].evidence_level, 3)

    def test_example_assessment_and_renderers(self):
        a = load_assessment(ROOT / "examples" / "assessment.toml", today=TODAY)
        self.assertEqual(a.meta["system"], "acme-support-agent")
        self.assertEqual(a.target_level, 3)
        self.assertIn("Roadmap to level 3", render_text(a))
        md = render_markdown(a)
        self.assertIn("| Dimension | Level |", md)
        d = a.to_dict()
        self.assertEqual(d["model_version"], "1.0")
        self.assertEqual(len(d["dimensions"]), 4)


if __name__ == "__main__":
    unittest.main()
