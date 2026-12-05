"""Measure one synthetic completion from inside the service's loopback namespace."""

import json
import re
import sys
import time
from http.client import HTTPConnection
from importlib.metadata import version
from pathlib import Path


MODEL = "swiss-ai/Apertus-v1.5-70B"
REVISION = "b212ebf8758bcd8200cc26b83a3f14759a94aa56"
REFERENCE = "K7M2"
CHAT_PATH = "/v1/chat/completions"
MAX_TOKENS = 12


def request(port, method, path, timeout, payload=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"{method} {path} returned HTTP {response.status}")
        if response.headers.get_content_type() != "application/json":
            raise ValueError(f"{method} {path} did not return JSON")
        raw = response.read(4097)
        if len(raw) > 4096:
            raise ValueError(f"{method} {path} exceeded the 4 KiB probe budget")
        return response.status, json.loads(raw)
    finally:
        connection.close()


def await_health(port):
    started = time.monotonic()
    deadline = started + 14 * 60
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            status, health = request(port, "GET", "/health", min(3, remaining))
        except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
            time.sleep(max(0, min(2, deadline - time.monotonic())))
            continue
        if health != {"status": "ok", "model": MODEL, "revision": REVISION}:
            raise ValueError("The health response identifies a different release or state")
        return status, round(time.monotonic() - started, 3)
    raise TimeoutError("The full-weight service did not answer /health within 14 minutes")


def verify_completion(response):
    if (response["object"] != "chat.completion" or response["model"] != MODEL
            or not re.fullmatch(r"chatcmpl-[0-9a-f]{32}", response["id"])
            or type(response["created"]) is not int or response["created"] <= 0):
        raise ValueError("Unexpected completion identity")
    choice, = response["choices"]
    message = choice["message"]
    if (choice["index"] != 0 or choice["finish_reason"] not in ("stop", "length")
            or message["role"] != "assistant" or not isinstance(message["content"], str)
            or not message["content"].strip()):
        raise ValueError("Expected one visible assistant completion")
    usage = response["usage"]
    counts = [usage[key] for key in ("prompt_tokens", "completion_tokens", "total_tokens")]
    if (any(type(count) is not int or count <= 0 for count in counts)
            or counts[1] > MAX_TOKENS or counts[0] + counts[1] != counts[2]):
        raise ValueError("Invalid completion token counts")
    return message["content"] == REFERENCE


def cpu_info():
    first_cpu = Path("/proc/cpuinfo").read_text().partition("\n\n")[0]
    fields = dict((k.strip(), v.strip()) for k, v in
                  (line.split(":", 1) for line in first_cpu.splitlines() if ":" in line))
    flags = set(fields["flags"].split())
    return {"model": fields["model name"], "bf16_flags": sorted(flags & {"avx512_bf16", "amx_bf16"})}


def main(port):
    health_status, wait_s = await_health(port)
    models_status, models = request(port, "GET", "/v1/models", 5)
    expected = {"id": MODEL, "object": "model", "owned_by": "swiss-ai", "revision": REVISION}
    if models != {"object": "list", "data": [expected]}:
        raise ValueError("Model discovery disagrees with the pinned release")
    prompt = f"Synthetic invoice. Reference: {REFERENCE}. What is the reference? Return only the four characters."
    payload = {"model": MODEL, "messages": [{"role": "user", "content": prompt}],
               "max_tokens": MAX_TOKENS, "temperature": 0}
    started = time.monotonic()
    status, response = request(port, "POST", CHAT_PATH, 240, payload)
    latency_s = round(time.monotonic() - started, 3)
    receipt = {"health_status": health_status, "models_status": models_status, "model": MODEL,
               "revision": REVISION, "readiness_wait_s": wait_s, "expected_reference": REFERENCE,
               "exact_match": verify_completion(response),
               "post": {"method": "POST", "path": CHAT_PATH, "status": status,
                        "latency_s": latency_s, "request": payload, "response": response},
               "runtime_versions": {name: version(name) for name in ("torch", "transformers", "accelerate")},
               "cpu": cpu_info()}
    print(json.dumps(receipt, separators=(",", ":"), allow_nan=False))


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].isdigit() or not 1 <= int(sys.argv[1]) <= 65535:
        raise SystemExit("Usage: python3 - PORT < probe.py")
    main(int(sys.argv[1]))
