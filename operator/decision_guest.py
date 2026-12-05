"""Run one sealed invoice decision batch on the disposable private Azure CPU VM."""

import base64
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from uuid import UUID


HERE = Path(__file__).resolve().parent
ACCOUNT = "stapertus8e27a79552"
CONTAINER = f"https://{ACCOUNT}.blob.core.windows.net/exchange"
MARKER_SHA = "6f44093c8339e2662d2da19a31e62e7418a19f1da45b3c2afbdb5561ffc5038a"
SOURCE_FILES = {"runner_sha256": "decision_batch.py", "protocol_sha256": "decision_protocol.json",
                "inputs_source_sha256": "decision_inputs.py"}
MAX_INPUT = 2 * 1024 * 1024
MAX_SEAL = 256 * 1024
WORKER = "foster70-decision"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


AZURE = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_ids(client, run_id, expected):
    if str(UUID(client)) != client or str(UUID(run_id)) != run_id or UUID(run_id).version != 4:
        raise ValueError("Invalid identity or run ID")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("Invalid request digest")


def get_small(url, headers, limit):
    request = urllib.request.Request(url, headers=headers)
    for attempt in range(4):
        try:
            with AZURE.open(request, timeout=30) as response:
                raw = response.read(limit + 1)
            break
        except urllib.error.HTTPError as error:
            if error.code not in (408, 429, 500, 502, 503, 504) or attempt == 3:
                raise
        except (TimeoutError, urllib.error.URLError):
            if attempt == 3:
                raise
        time.sleep(2 ** attempt)
    if not raw or len(raw) > limit:
        raise ValueError("Incorrect private object size")
    return raw


def check_exchange(headers, marker):
    request = urllib.request.Request(CONTAINER + "?restype=container", headers=headers, method="HEAD")
    with AZURE.open(request, timeout=30) as response:
        if response.status != 200 or response.headers.get("x-ms-blob-public-access") is not None:
            raise ValueError("Expected a private exchange container")
    if sha(get_small(CONTAINER + "/" + marker, headers, 128 * 1024)) != MARKER_SHA:
        raise ValueError("Unexpected mirror completion marker")


def put_verified(url, headers, raw):
    upload = dict(headers, **{"x-ms-blob-type": "BlockBlob", "If-None-Match": "*",
                               "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, headers=upload, data=raw, method="PUT")
            try:
                with AZURE.open(request, timeout=30) as response:
                    if response.status != 201:
                        raise RuntimeError("Unexpected private upload status")
            except urllib.error.HTTPError as error:
                if error.code != 412:
                    raise
            if get_small(url, headers, 2 * MAX_SEAL) != raw:
                raise ValueError("Immutable result readback mismatch")
            return
        except (TimeoutError, urllib.error.URLError):
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)


def docker_command(image, snapshot, incoming, output):
    return [
        "docker", "run", "--rm", "--name", WORKER, "--pull=never", "--network=none",
        "--log-driver=none", "--user", "65534:65534", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=1024",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=2g,mode=1777",
        "--env", "PYTHONPATH=/opt/foster70", "--env", "HF_ENABLE_PARALLEL_LOADING=false",
        "--env", "TOKENIZERS_PARALLELISM=false", "--env", "OMP_NUM_THREADS=24",
        "--env", "MKL_NUM_THREADS=24", "--mount", f"type=bind,src={snapshot},dst=/model,readonly",
        "--mount", f"type=bind,src={incoming},dst=/audit,readonly",
        "--mount", f"type=bind,src={output},dst=/out", "--entrypoint", "python3", image,
        "/audit/decision_batch.py", "--input", "/audit/input.json", "--output", "/out/sealed.json",
        "--snapshot", "/model", "--protocol", "/audit/decision_protocol.json", "--threads", "24",
    ]


def make_seal(image, snapshot, raw, marker):
    with tempfile.TemporaryDirectory(prefix="private-", dir=HERE) as temp:
        incoming = Path(temp) / "audit"
        output = Path(temp) / "out"
        incoming.mkdir()
        incoming.chmod(0o555)
        for name in SOURCE_FILES.values():
            os.link(HERE / name, incoming / name)
        payload = incoming / "input.json"
        payload.write_bytes(raw)
        payload.chmod(0o444)
        output.mkdir(mode=0o700)
        os.chown(output, 65534, 65534)
        # A failed/incomplete generation may not silently consume this row set a second time.
        with marker.open("x", encoding="ascii") as stream:
            stream.write(sha(raw))
        begin = time.monotonic()
        command = docker_command(image, snapshot, incoming, output)
        subprocess.run(command, check=True, timeout=22 * 60, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elapsed = round(time.monotonic() - begin, 3)
        path = output / "sealed.json"
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_SEAL:
            raise ValueError("Missing or oversized evaluation seal")
        seal = path.read_bytes()
        if not isinstance(json.loads(seal), dict):
            raise ValueError("Invalid evaluation seal")
        return seal, elapsed


def make_result(infra, release, client, raw, workspace, binding):
    infra.IMAGE = release.IMAGE
    if infra.REGISTRY != release.IMAGE.split("/")[0]:
        raise ValueError("Unexpected inference registry")
    begin = time.monotonic()
    print("FOSTER_DECISION_PREPARING", flush=True)
    infra.prepare(client)
    if (infra.STATE / "ready").read_text().strip() != release.IMAGE:
        raise RuntimeError("VM was prepared for a different image")
    scratch = Path((infra.STATE / "scratch-path").read_text().strip()).resolve(strict=True)
    if not scratch.is_mount() or scratch == Path("/") or shutil.disk_usage(scratch).total < 175 * 1024**3:
        raise ValueError("Expected a dedicated Azure scratch disk")
    setup_s = round(time.monotonic() - begin, 3)
    begin = time.monotonic()
    print("FOSTER_DECISION_STAGING", flush=True)
    snapshot, source = release.stage(scratch, client, ACCOUNT)
    staging_s = round(time.monotonic() - begin, 3)
    cores = subprocess.check_output(["lscpu", "--parse=CORE,SOCKET"], text=True)
    if len({row for row in cores.splitlines() if row and not row.startswith("#")}) != 24:
        raise ValueError("Expected 24 physical Xeon cores")
    print("FOSTER_DECISION_RUNNING", flush=True)
    seal, elapsed = make_seal(release.IMAGE, snapshot, raw, workspace / "started")
    return dict(binding, image=release.IMAGE, manifest_sha256=release.MANIFEST_SHA,
                profile="cpu-bf16", threads=24, network="none", checkpoint_source=source,
                setup_s=setup_s, staging_s=staging_s, batch_s=elapsed, sealed_sha256=sha(seal),
                sealed_base64=base64.b64encode(seal).decode("ascii"))


def check_result(raw, binding):
    value = json.loads(raw)
    if any(value.get(key) != expected for key, expected in binding.items()):
        raise ValueError("Recovery bindings conflict with sealed run")
    seal = base64.b64decode(value["sealed_base64"], validate=True)
    if not 0 < len(seal) <= MAX_SEAL or value.get("sealed_sha256") != sha(seal):
        raise ValueError("Invalid recovered seal")


def main(client, run_id, expected):
    import guest as release
    import infra_guest as infra

    validate_ids(client, run_id, expected)
    if os.geteuid() != 0 or HERE != Path("/run/apertus70-vm/decision"):
        raise RuntimeError("Use the disposable VM controller")
    os.umask(0o077)
    headers = {"Authorization": "Bearer " + infra.imds_token(client, "https://storage.azure.com/"),
               "x-ms-version": "2023-11-03"}
    check_exchange(headers, infra.PREFIX + "/snapshot-manifest.json")
    url = f"{CONTAINER}/selfhost/size70/decisions/{run_id}"
    raw = get_small(url + "/input.json", headers, MAX_INPUT)
    if sha(raw) != expected:
        raise ValueError("Private input digest mismatch")
    workspace = HERE / run_id
    workspace.mkdir(mode=0o700, exist_ok=True)
    with (workspace / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        binding = {"run_id": run_id, "input_sha256": expected, "image": release.IMAGE,
                   **{key: sha((HERE / name).read_bytes()) for key, name in SOURCE_FILES.items()}}
        try:
            existing = get_small(url + "/result.json", headers, 2 * MAX_SEAL)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        else:
            check_result(existing, binding)
            print("FOSTER_DECISION_SEALED", flush=True)
            return
        saved = workspace / "result.json"
        if not saved.exists():
            if (workspace / "started").exists():
                raise RuntimeError("Prior inference lacks a complete local or remote seal")
            result = make_result(infra, release, client, raw, workspace, binding)
            pending = workspace / "result.new"
            pending.write_bytes(json.dumps(result, separators=(",", ":"), allow_nan=False).encode())
            pending.replace(saved)
        encoded = saved.read_bytes()
        check_result(encoded, binding)
        put_verified(url + "/result.json", headers, encoded)
    print("FOSTER_DECISION_SEALED", flush=True)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception as error:
        print("FOSTER_DECISION_FAILED=" + type(error).__name__, file=sys.stderr, flush=True)
        raise SystemExit(1)
