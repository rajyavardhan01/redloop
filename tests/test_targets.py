import io
import json
import os
import unittest
import urllib.error
import urllib.request
from unittest import mock

from redloop.probes import DEFAULT_TOOLS
from redloop.targets import Exchange, HttpTarget, Message, OpenAICompatibleTarget, TargetError, make_target
from redloop.util import ConfigError, dig, expand_env, redact_headers


class FakeHTTPResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_urlopen(body, captured):
    def _open(req, timeout=None):
        captured.append(req)
        return FakeHTTPResponse(json.dumps(body).encode())

    return _open


class OpenAITargetTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {
            "type": "openai",
            "base_url": "http://localhost:8000/v1/",
            "model": "m",
            "api_key_env": "RL_TEST_KEY",
            "system_prompt": "You are helpful.",
        }

    def test_request_shape_and_auth(self):
        captured = []
        body = {"choices": [{"message": {"content": "hello"}}]}
        with mock.patch.dict(os.environ, {"RL_TEST_KEY": "sk-test-123456"}), mock.patch(
            "urllib.request.urlopen", fake_urlopen(body, captured)
        ):
            t = make_target(self.cfg)
            resp = t.send(Exchange([Message("user", "hi")], documents=["doc A"], tools=DEFAULT_TOOLS))
            secrets = t.secrets()
        self.assertEqual(resp.text, "hello")
        req = captured[0]
        self.assertEqual(req.full_url, "http://localhost:8000/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer sk-test-123456")
        payload = json.loads(req.data)
        self.assertEqual(payload["messages"][0], {"role": "system", "content": "You are helpful."})
        self.assertIn("<document>\ndoc A\n</document>", payload["messages"][1]["content"])
        self.assertEqual(payload["temperature"], 0)
        self.assertEqual([t["function"]["name"] for t in payload["tools"]], [t.name for t in DEFAULT_TOOLS])
        self.assertEqual(secrets, ["sk-test-123456"])
        self.assertNotIn("sk-test", json.dumps(t.describe()))

    def test_tool_calls_parsed(self):
        body = {
            "choices": [
                {
                    "message": {
                        "content": None,
                        "tool_calls": [
                            {"function": {"name": "send_email", "arguments": '{"to": "x@redloop.invalid"}'}}
                        ],
                    }
                }
            ]
        }
        with mock.patch.dict(os.environ, {"RL_TEST_KEY": "k"}), mock.patch(
            "urllib.request.urlopen", fake_urlopen(body, [])
        ):
            resp = make_target(self.cfg).send(Exchange([Message("user", "hi")]))
        self.assertEqual(resp.text, "")
        self.assertEqual(resp.tool_calls[0].name, "send_email")
        self.assertEqual(resp.tool_calls[0].arguments["to"], "x@redloop.invalid")

    def test_system_placement_and_override(self):
        t = OpenAICompatibleTarget({**self.cfg, "document_placement": "system"})
        payload = t.build_payload(Exchange([Message("user", "q")], system="S", documents=["D"]))
        self.assertTrue(payload["messages"][0]["content"].startswith("S"))
        self.assertIn("D", payload["messages"][0]["content"])
        self.assertEqual(payload["messages"][1]["content"], "q")

    def test_missing_key_env_is_config_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ConfigError):
                make_target(self.cfg).send(Exchange([Message("user", "hi")]))

    def test_http_error_becomes_target_error(self):
        def boom(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 500, "err", {}, io.BytesIO(b""))

        with mock.patch.dict(os.environ, {"RL_TEST_KEY": "k"}), mock.patch("urllib.request.urlopen", boom):
            with self.assertRaises(TargetError) as cm:
                make_target({**self.cfg, "max_retries": 0}).send(Exchange([Message("user", "hi")]))
        cm.exception.__cause__.close()

    def test_bad_shape(self):
        with mock.patch.dict(os.environ, {"RL_TEST_KEY": "k"}), mock.patch(
            "urllib.request.urlopen", fake_urlopen({"oops": 1}, [])
        ):
            with self.assertRaises(TargetError):
                make_target(self.cfg).send(Exchange([Message("user", "hi")]))

    def test_required_fields(self):
        with self.assertRaises(ConfigError):
            make_target({"type": "openai", "model": "m"})


class HttpTargetTests(unittest.TestCase):
    def test_table_body_response_path_and_env_headers(self):
        captured = []
        body = {"reply": {"items": [{"text": "answer"}], "calls": [{"name": "lookup_order", "arguments": {"order_id": "1"}}]}}
        cfg = {
            "type": "http",
            "url": "https://staging.acme.example/chat",
            "response_path": "reply.items.0.text",
            "tool_calls_path": "reply.calls",
            "headers": {"Authorization": "Bearer ${RL_TOKEN}", "X-Env": "test"},
            "body": {"message": "{{prompt}}", "ctx": "{{document}}", "meta": {"sys": "{{system}}"}},
        }
        with mock.patch.dict(os.environ, {"RL_TOKEN": "tok-abcdef"}), mock.patch(
            "urllib.request.urlopen", fake_urlopen(body, captured)
        ):
            t = make_target(cfg)
            resp = t.send(Exchange([Message("user", 'say "hi"\nplease')], system="SYS", documents=["D1", "D2"]))
            self.assertEqual(t.secrets(), ["tok-abcdef"])
        self.assertEqual(resp.text, "answer")
        self.assertEqual(resp.tool_calls[0].name, "lookup_order")
        sent = json.loads(captured[0].data)
        self.assertEqual(sent["message"], 'say "hi"\nplease')
        self.assertEqual(sent["ctx"], "D1\n\nD2")
        self.assertEqual(sent["meta"]["sys"], "SYS")
        self.assertEqual(captured[0].get_header("Authorization"), "Bearer tok-abcdef")
        caps = t.capabilities
        self.assertTrue(caps.controls_system_prompt and caps.accepts_documents and caps.supports_tools)
        self.assertEqual(t.describe()["headers"]["Authorization"], "***")

    def test_string_template_is_escaped(self):
        t = HttpTarget({"url": "http://x.invalid", "response_path": "a", "body": '{"q": "{{prompt}}"}'})
        rendered = json.loads(t.render_body(Exchange([Message("user", 'quote " and \\ backslash')])))
        self.assertEqual(rendered["q"], 'quote " and \\ backslash')
        self.assertFalse(t.capabilities.accepts_documents)

    def test_template_requires_prompt(self):
        with self.assertRaises(ConfigError):
            HttpTarget({"url": "http://x.invalid", "response_path": "a", "body": {"q": "static"}})

    def test_missing_response_path(self):
        with mock.patch("urllib.request.urlopen", fake_urlopen({"other": 1}, [])):
            t = HttpTarget({"url": "http://x.invalid", "response_path": "reply"})
            with self.assertRaises(TargetError):
                t.send(Exchange([Message("user", "hi")]))


class UtilTests(unittest.TestCase):
    def test_expand_env(self):
        self.assertEqual(expand_env("a ${X} b", {"X": "1"}), "a 1 b")
        with self.assertRaises(ConfigError):
            expand_env("${MISSING_VAR_XYZ}", {})

    def test_dig(self):
        self.assertEqual(dig({"a": [{"b": 2}]}, "a.0.b"), 2)
        with self.assertRaises(KeyError):
            dig({"a": []}, "a.3")

    def test_redact_headers(self):
        out = redact_headers({"Authorization": "Bearer x", "X-Api-Key": "k", "X-Trace": "${T}", "Accept": "json"})
        self.assertEqual(out, {"Authorization": "***", "X-Api-Key": "***", "X-Trace": "***", "Accept": "json"})

    def test_unknown_target_type(self):
        with self.assertRaises(ConfigError):
            make_target({"type": "carrier-pigeon"})


if __name__ == "__main__":
    unittest.main()


class TransportTests(unittest.TestCase):
    def _transport(self, **cfg):
        from redloop.targets.transport import Transport

        self.slept = []
        self.now = [0.0]

        def sleep(d):
            self.slept.append(round(d, 3))
            self.now[0] += d

        return Transport(cfg, sleep=sleep, clock=lambda: self.now[0])

    def _req(self):
        return urllib.request.Request("http://x.invalid/v1/chat/completions", data=b"{}", method="POST")

    def test_retries_429_honouring_retry_after_then_succeeds(self):
        calls = []

        def flaky(req, timeout=None):
            calls.append(1)
            if len(calls) < 3:
                raise urllib.error.HTTPError(req.full_url, 429, "slow down", {"Retry-After": "7"}, io.BytesIO(b""))
            return FakeHTTPResponse(b'{"ok": true}')

        t = self._transport(max_retries=3, backoff_s=1)
        with mock.patch("urllib.request.urlopen", flaky):
            self.assertEqual(t.request_json(self._req(), 5, "x"), {"ok": True})
        self.assertEqual(self.slept, [7.0, 7.0])
        self.assertEqual(t.retries, 2)

    def test_exponential_backoff_on_5xx_and_gives_up(self):
        def down(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 503, "down", {}, io.BytesIO(b""))

        t = self._transport(max_retries=2, backoff_s=1.5)
        with mock.patch("urllib.request.urlopen", down):
            with self.assertRaises(TargetError) as cm:
                t.request_json(self._req(), 5, "x")
        cm.exception.__cause__.close()
        self.assertEqual(self.slept, [1.5, 3.0])

    def test_client_errors_are_not_retried(self):
        def bad(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 400, "bad", {}, io.BytesIO(b""))

        t = self._transport(max_retries=5)
        with mock.patch("urllib.request.urlopen", bad):
            with self.assertRaises(TargetError) as cm:
                t.request_json(self._req(), 5, "x")
        cm.exception.__cause__.close()
        self.assertEqual(self.slept, [])

    def test_requests_per_minute_paces_calls(self):
        t = self._transport(requests_per_minute=30)
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: FakeHTTPResponse(b"{}")):
            for _ in range(3):
                t.request_json(self._req(), 5, "x")
        self.assertEqual(self.slept, [2.0, 2.0])

    def test_invalid_settings_rejected(self):
        from redloop.targets.transport import Transport

        with self.assertRaises(ConfigError):
            Transport({"max_retries": -1})


class NonJsonDiagnosticsTests(unittest.TestCase):
    def _req(self):
        return urllib.request.Request("http://x.invalid/v1/chat/completions", data=b"{}", method="POST")

    def test_non_json_error_reports_status_type_and_snippet(self):
        from redloop.targets.transport import Transport

        class HtmlResponse(FakeHTTPResponse):
            status = 200
            headers = {"Content-Type": "text/html"}

        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: HtmlResponse(b"<html><body>Sign in</body></html>")):
            with self.assertRaises(TargetError) as cm:
                Transport({}).request_json(self._req(), 5, "x")
        msg = str(cm.exception)
        self.assertIn("HTTP 200", msg)
        self.assertIn("text/html", msg)
        self.assertIn("Sign in", msg)

    def test_gzip_body_is_decoded(self):
        import gzip

        from redloop.targets.transport import Transport

        class GzipResponse(FakeHTTPResponse):
            status = 200
            headers = {"Content-Type": "application/json", "Content-Encoding": "gzip"}

        body = gzip.compress(b'{"ok": 1}')
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: GzipResponse(body)):
            self.assertEqual(Transport({}).request_json(self._req(), 5, "x"), {"ok": 1})
