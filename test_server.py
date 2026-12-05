"""Check the release discovery and completion contracts through the loopback socket."""

import json
import unittest
from http.client import HTTPConnection
from threading import Thread

from model import ContextLimit, MODEL, REVISION
from server import make_server


class FixtureBackend:
    def __init__(self):
        self.calls = []
        self.reply = ('{"answer":"CHF"}', "stop", 17, 6)
        self.failure = None

    def generate(self, messages, max_tokens):
        self.calls.append((messages, max_tokens))
        if self.failure:
            raise self.failure
        return self.reply


class LoopbackContract(unittest.TestCase):
    chat_path = "/v1/chat/completions"
    messages = [
        {"role": "system", "content": "Return one JSON object."},
        {"role": "user", "content": "Read the currency CHF."},
    ]

    def setUp(self):
        self.backend = FixtureBackend()
        self.server = make_server(self.backend, 0)
        self.addCleanup(self.server.server_close)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, data=None, headers=None):
        body = data
        if data is not None and not isinstance(data, bytes):
            body = json.dumps(data).encode("utf-8")
        connection = HTTPConnection(*self.server.server_address, timeout=3)
        try:
            connection.request(method, path, body, {"Content-Type": "application/json", **(headers or {})})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def payload(self, **controls):
        return {"model": MODEL, "messages": self.messages, **controls}

    def test_discovery_reports_the_loaded_release(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        status, body = self.request("GET", "/health")
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertIn(health["status"], ("ok", "ready"))
        self.assertEqual((health["model"], health["revision"]), (MODEL, REVISION))
        status, body = self.request("GET", "/v1/models")
        self.assertEqual(status, 200)
        self.assertEqual([model["id"] for model in json.loads(body)["data"]], [MODEL])
        self.assertFalse(self.backend.calls)

    def test_invoice_runner_receives_visible_completion_and_usage(self):
        data = self.payload(temperature=0, stream=False, max_tokens=48)
        status, body = self.request("POST", self.chat_path, data)
        self.assertEqual(status, 200)
        reply = json.loads(body)
        self.assertEqual(reply["model"], MODEL)
        self.assertEqual(reply["choices"][0]["message"], {"role": "assistant", "content": self.backend.reply[0]})
        self.assertEqual(reply["choices"][0]["finish_reason"], "stop")
        self.assertEqual(reply["usage"], {"prompt_tokens": 17, "completion_tokens": 6, "total_tokens": 23})
        self.assertEqual(self.backend.calls, [(self.messages, 48)])

    def test_optional_controls_and_multi_turn_history(self):
        history = self.messages + [
            {"role": "assistant", "content": "CHF"},
            {"role": "user", "content": "What currency did I give you?"},
        ]
        data = self.payload(messages=history, max_completion_tokens=8, n=1, top_p=1)
        self.backend.reply = ("CHF", "length", 84, 8)
        status, body = self.request("POST", self.chat_path, data)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["choices"][0]["finish_reason"], "length")
        self.assertEqual(self.backend.calls, [(history, 8)])
        status, _ = self.request("POST", self.chat_path, self.payload(messages=self.messages[1:]))
        self.assertEqual(status, 200)
        self.assertTrue(1 <= self.backend.calls[-1][1] <= 1024)

    def test_invalid_controls_and_roles_do_not_reach_model(self):
        for bad in (
            {"model": "unknown-release"}, {"stream": True}, {"temperature": 0.2}, {"n": 2}, {"top_p": 0.7},
            {"max_tokens": 0}, {"max_tokens": 1025}, {"max_tokens": True},
            {"max_tokens": 3, "max_completion_tokens": 4}, {"messages": []},
            {"messages": [{"role": "assistant", "content": "unpaired"}]},
            {"messages": self.messages + [{"role": "user", "content": "repeated user role"}]},
            {"messages": self.messages + [{"role": "assistant", "content": "ends on assistant"}]},
            {"messages": [{"role": "user", "content": "   "}]},
        ):
            with self.subTest(bad=bad):
                status, _ = self.request("POST", self.chat_path, self.payload(**bad))
                self.assertTrue(400 <= status < 500)
        self.assertFalse(self.backend.calls)

    def test_duplicate_json_keys_and_invalid_utf8_are_rejected(self):
        duplicate = b'{"model":"first",' + json.dumps(self.payload()).encode("utf-8")[1:]
        for raw in (duplicate, bytes([255]), b"{"):
            with self.subTest(raw=raw):
                status, _ = self.request("POST", self.chat_path, raw)
                self.assertEqual(status, 400)
        self.assertFalse(self.backend.calls)

    def test_rejects_oversize_or_untrusted_requests(self):
        status, _ = self.request("POST", self.chat_path, b"x" * (96 * 1024 + 1))
        self.assertEqual(status, 413)
        for headers in ({"Host": "example.invalid"}, {"Origin": "https://example.invalid"}):
            with self.subTest(headers=headers):
                status, _ = self.request("POST", self.chat_path, self.payload(), headers)
                self.assertEqual(status, 403)
        self.assertFalse(self.backend.calls)

    def test_backend_errors_do_not_expose_private_messages(self):
        for failure, expected_status, code in (
            (ContextLimit, 400, "context_length_exceeded"), (RuntimeError, 500, "model_failed")
        ):
            with self.subTest(failure=failure):
                self.backend.failure = failure("private synthetic test marker")
                status, body = self.request("POST", self.chat_path, self.payload())
                self.assertEqual(status, expected_status)
                self.assertNotIn(b"private synthetic test marker", body)
                self.assertEqual(json.loads(body)["error"]["code"], code)

    def test_busy_model_keeps_discovery_available(self):
        with self.server.generation_lock:
            status, _ = self.request("POST", self.chat_path, self.payload())
            self.assertEqual(status, 429)
            status, _ = self.request("GET", "/health")
            self.assertEqual(status, 200)
        self.assertFalse(self.backend.calls)
        status, _ = self.request("POST", self.chat_path, self.payload())
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
