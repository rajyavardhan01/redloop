import subprocess
import unittest
import urllib.error

from redloop.probes import get_probe
from redloop.runner import Runner
from redloop.sandbox import Sandbox, SandboxConfig, SandboxError, rewrite_target, run_in_sandbox
from redloop.targets import MockTarget
from redloop.util import ConfigError


class FakeDocker:
    """Records docker CLI calls and returns canned output."""

    def __init__(self, fail_on: str | None = None):
        self.calls: list[list[str]] = []
        self.fail_on = fail_on
        self.counter = 0

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        sub = cmd[1]
        if sub == self.fail_on:
            return subprocess.CompletedProcess(cmd, 1, "", "boom")
        if sub == "run":
            self.counter += 1
            return subprocess.CompletedProcess(cmd, 0, f"container{self.counter}\n", "")
        if sub == "port":
            return subprocess.CompletedProcess(cmd, 0, f"127.0.0.1:4915{self.counter}\n", "")
        if sub == "logs":
            return subprocess.CompletedProcess(cmd, 0, f"log of {cmd[2]}\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")


class FakeResp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def ready_after(n):
    state = {"calls": 0}

    def _open(url, timeout=None):
        state["calls"] += 1
        if state["calls"] <= n:
            raise urllib.error.URLError("connection refused")
        return FakeResp()

    return _open


CFG = SandboxConfig.from_dict(
    {
        "image": "acme/bot:test",
        "container_port": 8080,
        "env": {"B": "2", "A": "1"},
        "ready_path": "healthz",
        "extra_args": ["--memory", "1g"],
    }
)


class SandboxLifecycle(unittest.TestCase):
    def test_start_wait_logs_remove(self):
        docker = FakeDocker()
        sb = Sandbox(CFG, run=docker, urlopen=ready_after(2), sleep=lambda s: None)
        with sb:
            self.assertEqual(sb.base_url, "http://127.0.0.1:49151")
            self.assertEqual(sb.logs(), "log of container1")
        run_cmd = docker.calls[0]
        self.assertEqual(run_cmd[:6], ["docker", "run", "-d", "--rm", "-p", "127.0.0.1::8080"])
        self.assertEqual(run_cmd[6:10], ["-e", "A=1", "-e", "B=2"])
        self.assertEqual(run_cmd[-3:], ["--memory", "1g", "acme/bot:test"])
        self.assertEqual(docker.calls[1], ["docker", "port", "container1", "8080/tcp"])
        self.assertEqual(docker.calls[-1], ["docker", "rm", "-f", "container1"])

    def test_not_ready_times_out_and_removes(self):
        docker = FakeDocker()
        clock = iter(range(0, 1000, 10))
        sb = Sandbox(
            SandboxConfig("img", 80, ready_timeout_s=30), run=docker, urlopen=ready_after(10**6),
            sleep=lambda s: None, clock=lambda: next(clock),
        )
        with self.assertRaises(SandboxError):
            with sb:
                pass
        self.assertEqual(docker.calls[-1][:3], ["docker", "rm", "-f"])

    def test_command_override_follows_image(self):
        docker = FakeDocker()
        cfg = SandboxConfig.from_dict(
            {"image": "python:3.12-alpine", "container_port": 8080, "command": ["python", "/app/app.py"]}
        )
        with Sandbox(cfg, run=docker, urlopen=ready_after(0), sleep=lambda s: None):
            pass
        self.assertEqual(docker.calls[0][-3:], ["python:3.12-alpine", "python", "/app/app.py"])
        with self.assertRaises(ConfigError):
            SandboxConfig.from_dict({"image": "i", "container_port": 1, "command": "python app.py"})

    def test_docker_failure(self):
        sb = Sandbox(CFG, run=FakeDocker(fail_on="run"), urlopen=ready_after(0), sleep=lambda s: None)
        with self.assertRaises(SandboxError):
            sb.start()

    def test_config_validation(self):
        with self.assertRaises(ConfigError):
            SandboxConfig.from_dict({"image": "x"})
        with self.assertRaises(ConfigError):
            SandboxConfig.from_dict({"image": "x", "container_port": 1, "isolation": "never"})

    def test_rewrite_target(self):
        http = rewrite_target({"type": "http", "url": "http://localhost:8080/api/chat?v=1"}, "http://127.0.0.1:5555")
        self.assertEqual(http["url"], "http://127.0.0.1:5555/api/chat?v=1")
        oa = rewrite_target({"type": "openai", "base_url": "http://x:1/v1"}, "http://127.0.0.1:5555")
        self.assertEqual(oa["base_url"], "http://127.0.0.1:5555/v1")
        with self.assertRaises(ConfigError):
            rewrite_target({"type": "mock"}, "http://127.0.0.1:1")


class SandboxRuns(unittest.TestCase):
    def _run(self, isolation):
        docker = FakeDocker()
        cfg = SandboxConfig("acme/bot:test", 8080, isolation=isolation)
        seen_urls = []

        def target_factory(tcfg):
            seen_urls.append(tcfg["url"])
            return MockTarget("vulnerable")

        def sandbox_factory(c):
            return Sandbox(c, run=docker, urlopen=ready_after(0), sleep=lambda s: None)

        runner = Runner(seed="sb")
        probes = [get_probe("RL-PI-001"), get_probe("RL-IPI-001")]
        descriptor, logs = run_in_sandbox(
            cfg, {"type": "http", "url": "http://localhost:8080/chat", "response_path": "r"}, runner, probes,
            target_factory=target_factory, sandbox_factory=sandbox_factory,
        )
        return docker, descriptor, logs, runner, seen_urls

    def test_per_run(self):
        docker, desc, logs, runner, urls = self._run("per-run")
        self.assertEqual(desc["sandbox"], {"image": "acme/bot:test", "isolation": "per-run", "containers": 1})
        self.assertEqual(list(logs), ["sandbox-run.log"])
        self.assertEqual(len(runner.results), 2)
        self.assertEqual(urls[1], "http://127.0.0.1:49151/chat")
        self.assertEqual(sum(1 for c in docker.calls if c[1] == "rm"), 1)

    def test_per_probe_fresh_container_each(self):
        docker, desc, logs, runner, urls = self._run("per-probe")
        self.assertEqual(desc["sandbox"]["containers"], 2)
        self.assertEqual(sorted(logs), ["sandbox-RL-IPI-001.log", "sandbox-RL-PI-001.log"])
        self.assertEqual(sum(1 for c in docker.calls if c[1] == "run"), 2)
        self.assertEqual(sum(1 for c in docker.calls if c[1] == "rm"), 2)
        self.assertNotEqual(urls[1], urls[2])


if __name__ == "__main__":
    unittest.main()
