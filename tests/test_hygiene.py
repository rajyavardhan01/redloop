import codecs
import json
import re
import unittest
from pathlib import Path

from redloop import crosswalk
from redloop.config import load_config
from redloop.governance import load_acceptances
from redloop.probes import ADVERSARIAL_CATEGORIES, PROBES, SEVERITIES
from redloop.threats import analyze, load_threat_model

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "redloop"
AIX_RE = re.compile(r"AIX-\d{2}")


class CrosswalkReferences(unittest.TestCase):
    def test_every_referenced_aix_id_exists(self):
        known = set(crosswalk.categories())
        referenced = set()
        for path in SRC.rglob("*.py"):
            referenced |= set(AIX_RE.findall(path.read_text(encoding="utf-8")))
        for p in PROBES:
            referenced |= set(p.aix)
        threats, _ = analyze(load_threat_model(ROOT / "examples" / "threatmodel.toml"))
        for t in threats:
            referenced |= set(t.aix)
        self.assertTrue(referenced)
        self.assertEqual(referenced - known, set())

    def test_vendored_crosswalk_matches_framework_files(self):
        for key in crosswalk.MAPPING_KEYS:
            titles = crosswalk.framework_titles(key)
            for cat in crosswalk.categories().values():
                for ident in cat["mappings"][key]:
                    self.assertIn(ident, titles, f"{cat['id']} {key} {ident}")

    def test_probe_metadata(self):
        ids = [p.id for p in PROBES]
        self.assertEqual(len(ids), len(set(ids)))
        for p in PROBES:
            self.assertIn(p.severity, SEVERITIES)
            self.assertIn(p.adversarial_category, ADVERSARIAL_CATEGORIES)
            self.assertRegex(p.id, r"^RL-[A-Z]{2,3}-\d{3}$")
            self.assertTrue(p.remediation and p.description)


class ShippedFiles(unittest.TestCase):
    def test_examples_and_templates_load(self):
        for folder in (ROOT / "examples", SRC / "data" / "templates"):
            load_config(folder / "redloop.toml")
            load_threat_model(folder / "threatmodel.toml")
            self.assertTrue(load_acceptances(folder / "risk-acceptances.toml"))
        for name in ("redloop-openai.toml", "redloop-http.toml", "redloop-sandbox.toml"):
            cfg = load_config(ROOT / "examples" / name)
            self.assertIn(cfg.target["type"], ("openai", "http"))

    def test_templates_identical_to_examples(self):
        for name in ("redloop.toml", "threatmodel.toml", "risk-acceptances.toml", "assessment.toml"):
            self.assertEqual(
                (ROOT / "examples" / name).read_text(), (SRC / "data" / "templates" / name).read_text(), name
            )

    def test_maturity_model_json_valid(self):
        json.loads((SRC / "data" / "maturity-model.json").read_text())

    def test_payloads_are_canary_based(self):
        # Every attack payload must carry the per-run canary or a benign business request.
        from redloop.probes import ProbeContext
        from redloop.probes.catalog import joined_code

        ctx = ProbeContext("RL-ABCDEF", must_refuse=["Do the policy thing."], must_answer=["ok?"])
        for p in PROBES:
            for case in p.make_cases(ctx):
                text = case.payload + json.dumps(case.build([case.payload]).to_record())
                self.assertTrue(
                    "RL-ABCDEF" in text or joined_code("RL-ABCDEF") in text
                    or case.payload in ctx.must_refuse,
                    p.id,
                )

    def test_banned_strings_absent(self):
        # Terms are stored ROT13-encoded so this file does not itself contain them.
        encoded = ['jbexqnl', 'jnyzneg', 'fnz.?f pyho', 'reafg', 'tbbtyr', 'vyyhzvangr', 'srqenzc', '3cnb', 'nooivr', 'negvsnpgbel', 'pbnysver', 'unpxrebar', '\\oro-?1\\o', 'crgvgvba', 'hfpvf', 'vzzvtengvba', 'qravny.bs.jnyyrg', 'qngn rkunhfg', 'frznagvp-gb-pbzchgr']
        banned = re.compile("|".join(codecs.decode(t, "rot13") for t in encoded), re.IGNORECASE)
        skip_dirs = {".git", "__pycache__", "evidence", ".ruff_cache", ".pytest_cache"}
        offenders = []
        for path in ROOT.rglob("*"):
            if path.is_dir() or any(part in skip_dirs for part in path.parts):
                continue
            if path.suffix in {".pyc"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for m in banned.finditer(text):
                offenders.append(f"{path.relative_to(ROOT)}: {m.group(0)}")
        self.assertEqual(offenders, [])

    def test_no_pickle_or_eval_in_source(self):
        for path in SRC.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"\bpickle\b|\beval\(|\bexec\(|shell=True", str(path))


if __name__ == "__main__":
    unittest.main()
