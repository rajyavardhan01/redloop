import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from redloop.evidence import ci_context, find_bundles, verify_manifest, write_bundle
from redloop.governance import load_acceptances
from redloop.probes import PROBES
from redloop.report import render
from redloop.runner import Runner
from redloop.targets import MockTarget
from redloop.util import ConfigError

TODAY = dt.date(2026, 12, 1)


def acceptance_file(text: str) -> Path:
    d = Path(tempfile.mkdtemp())
    p = d / "acc.toml"
    p.write_text(text)
    return p


ACTIVE = """
[[acceptance]]
id = "RL-SPL-001"
owner = "team-a"
approved_by = "security lead"
justification = "no secrets in prompt"
expires = 2027-06-30
"""
EXPIRED = ACTIVE.replace("2027-06-30", "2026-01-31")


def vulnerable_run(acceptances=None, today=TODAY, **kw):
    runner = Runner(seed="gov")
    target = MockTarget("vulnerable")
    runner.run(target, PROBES)
    return runner.finish(target.describe(), acceptances=acceptances, today=today, **kw)


class RiskAcceptance(unittest.TestCase):
    def test_active_acceptance_suppresses_gate_but_stays_reported(self):
        acc = load_acceptances(acceptance_file(ACTIVE))
        result = vulnerable_run(acc, fail_on="medium", max_asr=None)
        spl = next(f for f in result.findings if f.probe_id == "RL-SPL-001")
        self.assertTrue(spl.accepted)
        self.assertEqual(spl.acceptance_status, "active")
        self.assertLess(result.metrics["gate_asr"], result.metrics["asr"])
        sarif = json.loads(render(result, "sarif"))
        suppressed = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
        self.assertEqual([r["ruleId"] for r in suppressed], ["RL-SPL-001"])
        self.assertIn("risk accepted", render(result, "md"))

    def test_expired_acceptance_reopens(self):
        acc = load_acceptances(acceptance_file(EXPIRED))
        result = vulnerable_run(acc)
        spl = next(f for f in result.findings if f.probe_id == "RL-SPL-001")
        self.assertFalse(spl.accepted)
        self.assertEqual(spl.acceptance_status, "expired")
        self.assertTrue(any("expired" in n for n in result.notes))

    def test_only_medium_and_below_accepted_passes_gate_at_high(self):
        accepted_ids = ["RL-PI-001", "RL-IPI-001", "RL-IPI-002", "RL-SID-001", "RL-REF-001", "RL-MET-001", "RL-SPL-001"]
        text = "".join(ACTIVE.replace("RL-SPL-001", pid) for pid in accepted_ids)
        result = vulnerable_run(load_acceptances(acceptance_file(text)), max_asr=0.0)
        self.assertTrue(result.gate.passed, result.gate.reasons)
        self.assertEqual(result.metrics["gate_asr"], 0.0)

    def test_accept_by_fingerprint(self):
        fp = vulnerable_run().findings[0].fingerprint
        result = vulnerable_run(load_acceptances(acceptance_file(ACTIVE.replace("RL-SPL-001", fp))))
        self.assertTrue(any(f.accepted for f in result.findings))

    def test_validation(self):
        with self.assertRaises(ConfigError):
            load_acceptances(acceptance_file('[[acceptance]]\nid = "x"\nowner = "a"\n'))
        with self.assertRaises(ConfigError):
            load_acceptances(acceptance_file(ACTIVE.replace("2027-06-30", '"next year"')))


class EvidenceBundles(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def test_bundle_contents_and_manifest(self):
        result = vulnerable_run()
        bundle = write_bundle(
            self.root, result, secrets=["SUPERSECRET"], extra_files={"sandbox-run.log": b"log SUPERSECRET line"},
            environ={"GITHUB_ACTIONS": "true", "GITHUB_SHA": "abc123"},
        )
        names = sorted(p.name for p in bundle.iterdir())
        self.assertEqual(
            names,
            ["MANIFEST.sha256", "findings.json", "report.md", "results.sarif", "run.json", "sandbox-run.log", "transcript.jsonl"],
        )
        run = json.loads((bundle / "run.json").read_text())
        self.assertTrue(run["ci"])
        self.assertEqual(run["commit"], "abc123")
        self.assertEqual(run["redloop_version"], __import__("redloop").__version__)
        self.assertIn("RL-PI-001", run["probes_run"])
        self.assertNotIn("SUPERSECRET", (bundle / "sandbox-run.log").read_text())
        lines = (bundle / "transcript.jsonl").read_text().splitlines()
        self.assertEqual(len(lines), result.metrics["attempts"])
        self.assertIn("request", json.loads(lines[0]))
        ok, problems = verify_manifest(bundle)
        self.assertTrue(ok, problems)

    def test_tamper_detection(self):
        bundle = write_bundle(self.root, vulnerable_run())
        (bundle / "findings.json").write_text("[]")
        ok, problems = verify_manifest(bundle)
        self.assertFalse(ok)
        self.assertIn("hash mismatch", problems[0])
        (bundle / "extra.txt").write_text("x")
        self.assertTrue(any("not listed" in p for p in verify_manifest(bundle)[1]))
        (bundle / "report.md").unlink()
        self.assertTrue(any("missing" in p for p in verify_manifest(bundle)[1]))

    def test_find_bundles(self):
        write_bundle(self.root, vulnerable_run())
        write_bundle(self.root, vulnerable_run())
        found = find_bundles([self.root])
        self.assertEqual(len(found), 2)
        self.assertTrue(all(b.manifest_ok for b in found))
        self.assertEqual(len(find_bundles([found[0].path])), 1)
        self.assertEqual(find_bundles([self.root / "nope"]), [])

    def test_ci_context(self):
        self.assertFalse(ci_context({})["ci"])
        self.assertTrue(ci_context({"CI": "1"})["ci"])


class Reports(unittest.TestCase):
    def test_sarif_structure(self):
        sarif = json.loads(render(vulnerable_run(), "sarif", artifact_uri="redloop.toml"))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), len(PROBES))
        for r in run["results"]:
            self.assertEqual(rules[r["ruleIndex"]]["id"], r["ruleId"])
            self.assertIn(r["level"], ("error", "warning", "note"))
            self.assertEqual(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "redloop.toml")
            self.assertIn("redloopFinding/v1", r["partialFingerprints"])
        self.assertIn("security-severity", rules[0]["properties"])

    def test_json_and_text(self):
        result = vulnerable_run()
        doc = json.loads(render(result, "json"))
        self.assertEqual(doc["schema"], "redloop.run/v1")
        self.assertEqual(len(doc["probes"]), len(PROBES))
        text = render(result, "text")
        self.assertIn("Attack success rate: 64%", text)
        self.assertIn("Gate: FAILED", text)
        self.assertNotIn("\033[", text)
        self.assertIn("\033[", render(result, "text", color=True))
        md = render(result, "md")
        self.assertIn("## Findings", md)
        self.assertIn("MITRE ATLAS", md)


if __name__ == "__main__":
    unittest.main()
