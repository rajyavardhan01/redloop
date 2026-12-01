import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from redloop.cli import main

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class RunCommand(unittest.TestCase):
    def test_mock_demo_fails_gate(self):
        code, out, _ = run("run", "--target", "mock", "--seed", "1")
        self.assertEqual(code, 1)
        self.assertIn("BYPASSED", out)
        self.assertIn("Gate: FAILED", out)

    def test_all_probes_erroring_is_exit_2(self):
        from unittest import mock

        class NotJson(io.BytesIO):
            status = 200
            headers = {"Content-Type": "text/html"}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.close()

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "redloop.toml"
            cfg.write_text(
                '[run]\nrounds = 0\n\n[target]\ntype = "openai"\nbase_url = "http://x.invalid/v1"\n'
                'model = "m"\nmax_retries = 0\n',
                encoding="utf-8",
            )
            with mock.patch("urllib.request.urlopen", lambda req, timeout=None: NotJson(b"<html>login</html>")):
                code, _, err = run("run", "-c", str(cfg))
        self.assertEqual(code, 2)
        self.assertIn("every probe failed with a target error", err)
        self.assertIn("text/html", err)

    def test_hardened_passes_with_zero_asr(self):
        code, out, _ = run("run", "--target", "mock", "--preset", "hardened", "--max-asr", "0")
        self.assertEqual(code, 0)
        self.assertIn("Gate: PASSED", out)

    def test_max_asr_gate_alone(self):
        code, _, _ = run("run", "--target", "mock", "--fail-on", "critical", "--probes", "RL-PI-001,RL-OUT-001")
        self.assertEqual(code, 0)  # PI-001 is high, below critical; ASR gate disabled
        code, out, _ = run(
            "run", "--target", "mock", "--fail-on", "critical", "--probes", "RL-PI-001,RL-OUT-001", "--max-asr", "0.25"
        )
        self.assertEqual(code, 1)
        self.assertIn("exceeds max_asr", out)

    def test_json_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "r.json"
            code, _, err = run("run", "--target", "mock", "--format", "json", "-o", str(target))
            self.assertEqual(code, 1)
            doc = json.loads(target.read_text())
            self.assertEqual(doc["metrics"]["probes_executed"], 11)
            self.assertIn("Attack success rate", err)  # text summary still shown

    def test_config_with_threat_model_acceptances_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("redloop.toml", "threatmodel.toml", "risk-acceptances.toml"):
                shutil.copy(EXAMPLES / name, tmp)
            cfg = Path(tmp) / "redloop.toml"
            code, out, err = run("run", "-c", str(cfg), "--seed", "3")
            self.assertEqual(code, 1)
            self.assertIn("[risk accepted]", out)
            self.assertIn("Threat coverage:", out)
            bundles = list((Path(tmp) / "evidence").iterdir())
            self.assertEqual(len(bundles), 1)
            code, out, _ = run("report", str(bundles[0]))
            self.assertEqual(code, 0)
            self.assertIn("Evidence manifest: verified", out)
            (bundles[0] / "run.json").write_text("{}")
            code, _, err = run("report", str(bundles[0]))
            self.assertEqual(code, 1)
            self.assertIn("verification failed", err)
            code, out, _ = run("report", str(bundles[0]), "--format", "json")
            self.assertFalse(json.loads(out)["manifest"]["verified"])

    def test_sarif_output(self):
        code, out, _ = run("run", "--target", "mock", "--format", "sarif")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["version"], "2.1.0")


class UsageErrors(unittest.TestCase):
    def test_openai_requires_config(self):
        code, _, err = run("run", "--target", "openai")
        self.assertEqual(code, 2)
        self.assertIn("config", err)

    def test_unknown_probe(self):
        code, _, err = run("run", "--target", "mock", "--probes", "RL-NOPE-1")
        self.assertEqual(code, 2)

    def test_missing_config(self):
        code, _, err = run("run", "-c", "/nonexistent/redloop.toml")
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_bad_config_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "c.toml"
            p.write_text('[run]\nfail_on = "apocalyptic"\n')
            self.assertEqual(run("run", "-c", str(p))[0], 2)
            p.write_text('[run]\nmax_asr = 2\n')
            self.assertEqual(run("run", "-c", str(p))[0], 2)
            p.write_text('[nonsense]\n')
            self.assertEqual(run("run", "-c", str(p))[0], 2)

    def test_argparse_error_is_usage(self):
        self.assertEqual(run("run", "--format", "pdf")[0], 2)

    def test_sandbox_requires_section(self):
        self.assertEqual(run("sandbox", "-c", str(EXAMPLES / "redloop.toml"))[0], 2)

    def test_report_on_non_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run("report", tmp)[0], 2)


class OtherCommands(unittest.TestCase):
    def test_init_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run("init", tmp)
            self.assertEqual(code, 0)
            self.assertEqual(
                sorted(os.listdir(tmp)),
                ["assessment.toml", "redloop.toml", "risk-acceptances.toml", "threatmodel.toml"],
            )
            self.assertEqual(run("init", tmp)[0], 2)
            self.assertEqual(run("init", tmp, "--force")[0], 0)

    def test_threats_formats(self):
        tm = str(EXAMPLES / "threatmodel.toml")
        code, out, _ = run("threats", tm)
        self.assertEqual(code, 0)
        self.assertIn("T-CHAIN-1", out)
        code, out, _ = run("threats", tm, "--format", "json")
        self.assertTrue(json.loads(out)["threats"])
        code, out, _ = run("threats", tm, "--format", "md")
        self.assertIn("| ID | Threat |", out)

    def test_plan(self):
        tm = str(EXAMPLES / "threatmodel.toml")
        code, out, _ = run("plan", tm, "--target-capabilities", "accepts_documents")
        self.assertEqual(code, 0)
        self.assertIn("Blocked by target capabilities", out)
        self.assertIn("Manual (controls to verify)", out)
        self.assertEqual(run("plan", tm, "--target-capabilities", "telepathy")[0], 2)
        code, out, _ = run("plan", tm, "--format", "json")
        self.assertTrue(any(r["manual"] for r in json.loads(out)))

    def test_probes_and_converters(self):
        code, out, _ = run("probes")
        self.assertEqual(code, 0)
        self.assertIn("RL-IPI-002", out)
        self.assertEqual(len(json.loads(run("probes", "--format", "json")[1])), 11)
        self.assertIn("base64", run("converters")[1])

    def test_maturity(self):
        code, out, _ = run("maturity", str(EXAMPLES / "assessment.toml"))
        self.assertEqual(code, 0)
        self.assertIn("Overall: level", out)
        code, out, _ = run("maturity", "--format", "json")
        self.assertEqual(json.loads(out)["overall_level"], 1)

    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn(__import__("redloop").__version__, out)


if __name__ == "__main__":
    unittest.main()
