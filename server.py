"""Private, loopback-only text inference for the pinned Apertus checkpoint."""

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from uuid import uuid4

from model import ContextLimit, MODEL, REVISION


MAX_BODY_BYTES = 96 * 1024
MAX_OUTPUT_TOKENS = 1024
MAX_MESSAGES = 32
REQUEST_FIELDS = {"model", "messages", "max_tokens", "max_completion_tokens", "temperature", "stream", "n", "top_p"}


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate_key")
    return fields


def validate_messages(messages):
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise ValueError("invalid_messages")
    expected = "user"
    for index, message in enumerate(messages):
        if type(message) is not dict or message.keys() != {"role", "content"}:
            raise ValueError("invalid_message")
        role, content = message["role"], message["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("invalid_content")
        content.encode("utf-8", errors="strict")
        if index == 0 and role == "system":
            continue
        if role != expected:
            raise ValueError("invalid_turn_order")
        expected = "assistant" if role == "user" else "user"
    if expected != "assistant":
        raise ValueError("missing_user_turn")


def read_request(body):
    request = json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields)
    if type(request) is not dict or request.keys() - REQUEST_FIELDS or request.get("model") != MODEL:
        raise ValueError("invalid_request")
    if "max_tokens" in request and "max_completion_tokens" in request:
        raise ValueError("ambiguous_limit")
    limit = request.get("max_tokens", request.get("max_completion_tokens", 128))
    if type(limit) is not int or not 1 <= limit <= MAX_OUTPUT_TOKENS:
        raise ValueError("invalid_limit")
    if request.get("stream", False) is not False:
        raise ValueError("invalid_stream")
    for key, value in (("temperature", 0), ("top_p", 1), ("n", 1)):
        control = request.get(key, value)
        types = {int} if key == "n" else {int, float}
        if type(control) not in types or control != value:
            raise ValueError("unsupported_generation_controls")
    messages = request.get("messages")
    validate_messages(messages)
    return messages, limit


class Handler(BaseHTTPRequestHandler):
    server_version = "foster"
    sys_version = ""
    timeout = 15

    def log_message(self, fmt, *args):
        # Request paths, user text and credentials stay out of the process log.
        pass

    def reply(self, status, value):
        body = json.dumps(value, ensure_ascii=True, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(body)

    def error(self, status, code):
        self.reply(status, {"error": {"code": code}})

    def send_error(self, code, message=None, explain=None):
        self.error(code, "invalid_http_request")

    def trusted_peer(self):
        address, port = self.server.server_address
        return (self.headers.get_all("Host") == [f"{address}:{port}"]
                and "Origin" not in self.headers and "Sec-Fetch-Site" not in self.headers)

    def do_GET(self):
        if not self.trusted_peer():
            return self.error(403, "untrusted_origin")
        if self.path == "/health":
            return self.reply(200, {"status": "ok", "model": MODEL, "revision": REVISION})
        if self.path == "/v1/models":
            return self.reply(200, {"object": "list", "data": [
                {"id": MODEL, "object": "model", "owned_by": "swiss-ai", "revision": REVISION},
            ]})
        self.error(404, "unknown_path")

    def do_POST(self):
        if not self.trusted_peer():
            return self.error(403, "untrusted_origin")
        if self.path != "/v1/chat/completions":
            return self.error(404, "unknown_path")
        if ("Transfer-Encoding" in self.headers or "Content-Encoding" in self.headers
                or len(self.headers.get_all("Content-Type", [])) != 1
                or self.headers.get_content_type() != "application/json"):
            return self.error(415, "unsupported_body")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 10:
            return self.error(411, "invalid_content_length")
        length = int(lengths[0])
        if length > MAX_BODY_BYTES:
            return self.error(413, "request_too_large")
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("short_body")
            messages, limit = read_request(body)
        except (ValueError, RecursionError, OSError):
            return self.error(400, "invalid_request")
        if not self.server.generation_lock.acquire(blocking=False):
            return self.error(429, "model_busy")
        try:
            content, reason, prompt_tokens, output_tokens = self.server.backend.generate(messages, limit)
        except ContextLimit:
            return self.error(400, "context_length_exceeded")
        except Exception:
            return self.error(500, "model_failed")
        finally:
            self.server.generation_lock.release()
        self.reply(200, {
            "id": f"chatcmpl-{uuid4().hex}", "created": int(time.time()), "model": MODEL,
            "object": "chat.completion", "choices": [{"index": 0, "finish_reason": reason,
                "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": output_tokens,
                      "total_tokens": prompt_tokens + output_tokens},
        })


def make_server(backend, port):
    # Numeric IPv4 loopback is part of the API boundary and the invoice runner contract.
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.backend = backend
    server.generation_lock = Lock()
    return server
