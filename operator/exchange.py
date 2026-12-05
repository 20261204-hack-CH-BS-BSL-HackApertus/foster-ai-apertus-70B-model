"""Relay one private blob request to the network-isolated 70B HTTP service."""

import base64
import fcntl
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

import infra_guest


MODEL = "swiss-ai/Apertus-v1.5-70B"
IMAGE = ("acrapertus8e27a79552.azurecr.io/foster/apertus-70b-service@sha256:"
         "d07ab85c743e650c7658db48ff3861a498e1f72ebab998b6edb72e5c9979676f")
SERVER = "foster70-http"
CONTAINER_PORT = 8710
MAX_BODY_BYTES = 96 * 1024
API_VERSION = "2023-11-03"
HERE = Path(__file__).resolve().parent

HTTP_CLIENT = r"""
import base64
import hashlib
import http.client
import json
import sys
import time

raw = sys.stdin.buffer.read(98305)
if not raw or len(raw) > 98304:
    raise SystemExit(2)
connection = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=240)
started = time.monotonic()
try:
    connection.request("POST", "/v1/chat/completions", raw,
                       {"Content-Type": "application/json"})
    response = connection.getresponse()
    body = response.read(98305)
    if len(body) > 98304:
        raise SystemExit(3)
    json.loads(body)
    result = {
        "http_status": response.status,
        "content_type": response.headers.get_content_type(),
        "body_base64": base64.b64encode(body).decode("ascii"),
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "latency_s": round(time.monotonic() - started, 3),
    }
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
finally:
    connection.close()
"""


def now():
    return datetime.now(timezone.utc).isoformat()


def validate_uuid(value):
    parsed = UUID(value)
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError("Request ID must be a canonical UUID4")
    return value


def validate_inputs(client_id, account, request_id, expected_sha):
    infra_guest.checked_uuid(client_id)
    validate_uuid(request_id)
    if not re.fullmatch(r"[a-z0-9]{3,24}", account):
        raise ValueError("Invalid storage account")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
        raise ValueError("Invalid request digest")


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return result


def validate_request(raw, expected_sha):
    if not raw or len(raw) > MAX_BODY_BYTES:
        raise ValueError("Request exceeds the private exchange budget")
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("Private request digest mismatch")
    payload = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if type(payload) is not dict or payload.get("model") != MODEL:
        raise ValueError("Request does not select the pinned model")
    if not isinstance(payload.get("messages"), list) or not payload["messages"]:
        raise ValueError("Request requires at least one message")


def blob_url(account, request_id, name):
    return (f"https://{account}.blob.core.windows.net/exchange/"
            f"selfhost/http70/requests/{request_id}/{name}")


def authorized_headers(token):
    return {"Authorization": "Bearer " + token, "x-ms-version": API_VERSION}


def blob_exists(url, headers):
    request = urllib.request.Request(url, headers=headers, method="HEAD")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status == 200
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


def read_blob(url, headers):
    return infra_guest.endpoint(url, headers=headers, limit=MAX_BODY_BYTES)


def write_blob(url, headers, raw):
    request_headers = dict(headers, **{"x-ms-blob-type": "BlockBlob", "If-None-Match": "*",
                                      "Content-Type": "application/json"})
    for attempt in range(4):
        request = urllib.request.Request(url, headers=request_headers, data=raw, method="PUT")
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                if response.status != 201:
                    raise RuntimeError("Private result upload was not created")
                return
        except OSError:
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)


def verify_service():
    state = subprocess.check_output(
        ["docker", "inspect", "-f", "{{.State.Running}} {{.Config.Image}}", SERVER],
        text=True, stderr=subprocess.DEVNULL,
    ).strip()
    if state != f"true {IMAGE}":
        raise RuntimeError("Pinned private service is unavailable")


def call_service(raw):
    result = subprocess.run(
        ["docker", "exec", "-i", SERVER, "python3", "-c", HTTP_CLIENT, str(CONTAINER_PORT)],
        input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=300, check=False,
    )
    if result.returncode or len(result.stdout) > MAX_BODY_BYTES:
        raise RuntimeError("Private HTTP client failed")
    response = json.loads(result.stdout)
    body = base64.b64decode(response["body_base64"], validate=True)
    if hashlib.sha256(body).hexdigest() != response["body_sha256"]:
        raise ValueError("HTTP response digest mismatch")
    if response["content_type"] != "application/json":
        raise ValueError("HTTP service did not return JSON")
    return response


def exchange(client_id, account, request_id, expected_sha):
    token = infra_guest.imds_token(client_id, "https://storage.azure.com/")
    headers = authorized_headers(token)
    request_url = blob_url(account, request_id, "request.json")
    result_url = blob_url(account, request_id, "result.json")
    lock = HERE / f"exchange-{request_id}.lock"
    with lock.open("a", encoding="utf-8") as stream:
        lock.chmod(0o600)
        fcntl.flock(stream, fcntl.LOCK_EX)
        if blob_exists(result_url, headers):
            return
        raw = read_blob(request_url, headers)
        validate_request(raw, expected_sha)
        verify_service()
        response = call_service(raw)
        receipt = {
            "request_id": request_id,
            "request_sha256": expected_sha,
            "completed_at": now(),
            "model": MODEL,
            "image": IMAGE,
            "endpoint": "/v1/chat/completions",
            "response": response,
        }
        encoded = json.dumps(receipt, separators=(",", ":"), allow_nan=False).encode()
        write_blob(result_url, headers, encoded)


def main():
    if len(sys.argv) != 5:
        raise ValueError("Expected identity, account, request ID and request digest")
    validate_inputs(*sys.argv[1:])
    exchange(*sys.argv[1:])
    print("FOSTER_HTTP_EXCHANGE_READY", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"FOSTER_HTTP_EXCHANGE_FAILED={type(error).__name__}", file=sys.stderr, flush=True)
        raise SystemExit(1)
