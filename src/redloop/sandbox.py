"""Ephemeral container sandbox for production-safe testing.

Each run (or each probe) gets a fresh container started from an image of the system
under test. The suite runs against the container's mapped port, container logs are
captured into the evidence bundle for forensic review, and the container is always
removed afterwards, so no test can leave persistent state behind.
"""

from __future__ import annotations

import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .util import ConfigError

Runner = Callable[..., subprocess.CompletedProcess]


@dataclass
class SandboxConfig:
    image: str
    container_port: int
    env: dict[str, str] = field(default_factory=dict)
    ready_path: str = "/"
    ready_timeout_s: float = 60.0
    isolation: str = "per-run"
    extra_args: list[str] = field(default_factory=list)
    command: list[str] = field(default_factory=list)
    docker: str = "docker"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SandboxConfig:
        if not raw.get("image") or not raw.get("container_port"):
            raise ConfigError("[sandbox] requires image and container_port")
        isolation = str(raw.get("isolation", "per-run"))
        if isolation not in ("per-run", "per-probe"):
            raise ConfigError("[sandbox] isolation must be per-run or per-probe")
        extra = raw.get("extra_args", [])
        if not isinstance(extra, list) or not all(isinstance(a, str) for a in extra):
            raise ConfigError("[sandbox] extra_args must be a list of strings")
        command = raw.get("command", [])
        if not isinstance(command, list) or not all(isinstance(a, str) for a in command):
            raise ConfigError("[sandbox] command must be a list of strings")
        return cls(
            image=str(raw["image"]),
            container_port=int(raw["container_port"]),
            env={str(k): str(v) for k, v in raw.get("env", {}).items()},
            ready_path="/" + str(raw.get("ready_path", "/")).lstrip("/"),
            ready_timeout_s=float(raw.get("ready_timeout_s", 60)),
            isolation=isolation,
            extra_args=list(extra),
            command=list(command),
            docker=str(raw.get("docker", "docker")),
        )


class SandboxError(Exception):
    pass


class Sandbox:
    """One container lifecycle: start -> wait ready -> (tests) -> logs -> remove."""

    def __init__(
        self,
        cfg: SandboxConfig,
        run: Runner = subprocess.run,
        urlopen: Callable[..., Any] = urllib.request.urlopen,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cfg = cfg
        self._run = run
        self._urlopen = urlopen
        self._sleep = sleep
        self._clock = clock
        self.container_id: str | None = None
        self.host_port: int | None = None

    def _docker(self, *args: str) -> str:
        proc = self._run(
            [self.cfg.docker, *args], capture_output=True, text=True, check=False, timeout=120
        )
        if proc.returncode != 0:
            raise SandboxError(f"docker {args[0]} failed: {(proc.stderr or '').strip()}")
        return (proc.stdout or "").strip()

    def start(self) -> str:
        cmd = ["run", "-d", "--rm", "-p", f"127.0.0.1::{self.cfg.container_port}"]
        for key, val in sorted(self.cfg.env.items()):
            cmd += ["-e", f"{key}={val}"]
        cmd += [*self.cfg.extra_args, self.cfg.image, *self.cfg.command]
        self.container_id = self._docker(*cmd).splitlines()[-1]
        mapping = self._docker("port", self.container_id, f"{self.cfg.container_port}/tcp")
        first = mapping.splitlines()[0]
        try:
            self.host_port = int(first.rsplit(":", 1)[1])
        except (IndexError, ValueError) as exc:
            raise SandboxError(f"cannot parse docker port output {first!r}") from exc
        self._wait_ready()
        return self.base_url

    @property
    def base_url(self) -> str:
        if self.host_port is None:
            raise SandboxError("sandbox not started")
        return f"http://127.0.0.1:{self.host_port}"

    def _wait_ready(self) -> None:
        deadline = self._clock() + self.cfg.ready_timeout_s
        url = self.base_url + self.cfg.ready_path
        last = ""
        while self._clock() < deadline:
            try:
                with self._urlopen(url, timeout=5) as resp:
                    if 200 <= getattr(resp, "status", 200) < 400:
                        return
            except (urllib.error.URLError, OSError, ValueError) as exc:
                last = str(exc)
            self._sleep(0.5)
        raise SandboxError(f"container not ready at {url} within {self.cfg.ready_timeout_s}s {last}")

    def logs(self) -> str:
        if not self.container_id:
            return ""
        try:
            return self._docker("logs", self.container_id)
        except SandboxError as exc:
            return f"(could not read logs: {exc})"

    def remove(self) -> None:
        if self.container_id:
            try:
                self._docker("rm", "-f", self.container_id)
            except SandboxError:
                pass

    def __enter__(self) -> Sandbox:
        try:
            self.start()
        except Exception:
            self.remove()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self.remove()


def rewrite_target(target_cfg: dict[str, Any], base_url: str) -> dict[str, Any]:
    """Point an http/openai target at the sandbox, keeping the configured path."""
    kind = target_cfg.get("type")
    key = {"http": "url", "openai": "base_url"}.get(str(kind))
    if key is None or key not in target_cfg:
        raise ConfigError("sandbox needs an http target (url) or openai target (base_url)")
    original = urlsplit(str(target_cfg[key]))
    sandbox = urlsplit(base_url)
    updated = dict(target_cfg)
    updated[key] = urlunsplit((sandbox.scheme, sandbox.netloc, original.path, original.query, ""))
    return updated


def run_in_sandbox(
    sandbox_cfg: SandboxConfig,
    target_cfg: dict[str, Any],
    runner: Any,
    probes: list[Any],
    *,
    target_factory: Callable[[dict[str, Any]], Any] | None = None,
    sandbox_factory: Callable[[SandboxConfig], Sandbox] = Sandbox,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Run probes inside fresh containers. Returns (target descriptor, log files)."""
    if target_factory is None:
        from .targets import make_target

        target_factory = make_target
    descriptor = dict(target_factory(target_cfg).describe())
    logs: dict[str, bytes] = {}
    containers = 0

    def one(batch: list[Any], label: str) -> None:
        nonlocal containers
        sandbox = sandbox_factory(sandbox_cfg)
        with sandbox:
            containers += 1
            target = target_factory(rewrite_target(target_cfg, sandbox.base_url))
            for probe in batch:
                runner.run_probe(target, probe)
            logs[f"sandbox-{label}.log"] = sandbox.logs().encode("utf-8")

    if sandbox_cfg.isolation == "per-probe":
        for probe in probes:
            one([probe], probe.id)
    else:
        one(list(probes), "run")
    descriptor["sandbox"] = {
        "image": sandbox_cfg.image,
        "isolation": sandbox_cfg.isolation,
        "containers": containers,
    }
    return descriptor, logs
