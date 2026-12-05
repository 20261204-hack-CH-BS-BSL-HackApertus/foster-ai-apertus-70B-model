"""Run the registered historical 24-invoice batch inside its private Azure VM."""

import base64
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from uuid import UUID

import decision_guest as transport


HERE = Path(__file__).resolve().parent
REMOTE = Path("/run/apertus70-vm/historical24")
RUN_ID = "fa366b70-c913-40b7-8fe0-dccb81579bd8"
INPUT_SHA = "e30e9d1ff93666492c6ef1dbdc52bbabd93229031d02ff61fae98ae45d4b0a92"
INPUT_SIZE = 20281
DATASET = "historical24"
WORKER = "foster70-historical24"
SERVICE = "foster-apertus70-historical24.service"
TIMER = "foster70-historical24-cutoff"
SOURCES = {"runner_sha256": "historical_batch.py", "protocol_sha256": "decision_protocol.json",
           "inputs_source_sha256": "historical_inputs.py", "shared_runner_sha256": "decision_batch.py",
           "shared_inputs_sha256": "decision_inputs.py", "historical_protocol_sha256": "historical_protocol.json"}


def identities(client, run_id, expected, registration):
    transport.validate_ids(client, run_id, expected)
    if run_id != RUN_ID or expected != INPUT_SHA or not re.fullmatch(r"[0-9a-f]{64}", registration):
        raise ValueError("The run, input, or registration differs from the historical study")


def instance_id(infra):
    url = "http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text"
    value = infra.endpoint(url, headers={"Metadata": "true"}, limit=80, direct=True).decode().strip()
    if str(UUID(value)) != value:
        raise ValueError("Invalid managed VM instance")
    return value


def local_cutoff(stop_at, now):
    stop = datetime.fromisoformat(stop_at)
    if stop.utcoffset() != timedelta(0) or not 6 < (stop - now).total_seconds() <= 33 * 60:
        raise ValueError("Invalid or expired historical generation deadline")
    return (stop - timedelta(seconds=5)).replace(microsecond=0)


def arm_cutoff(stop_at):
    cutoff = local_cutoff(stop_at, datetime.now(timezone.utc))
    command = (f"/usr/bin/systemctl kill --signal=KILL {SERVICE} || true; "
               f"/usr/bin/docker rm -f {WORKER} foster70-stage >/dev/null 2>&1 || true")
    subprocess.run(["systemd-run", "--quiet", "--unit=" + TIMER,
                    "--on-calendar=" + cutoff.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "--timer-property=AccuracySec=1ms", "--timer-property=RandomizedDelaySec=0",
                    "/bin/sh", "-c", command], check=True, timeout=8)
    subprocess.run(["systemctl", "is-active", "--quiet", TIMER + ".timer"], check=True, timeout=5)
    return cutoff


def read_input(url, headers, vm_id, registration):
    meta = {"runid": RUN_ID, "vmid": vm_id, "inputsha256": INPUT_SHA,
            "registrationsha256": registration, "datasetid": DATASET}
    head = urllib.request.Request(url, headers=headers, method="HEAD")
    with transport.AZURE.open(head, timeout=30) as response:
        etag = response.headers.get("ETag", "")
        if (response.status != 200 or int(response.headers["Content-Length"]) != INPUT_SIZE
                or not re.fullmatch(r'"0x[0-9A-Fa-f]+"', etag)
                or any(response.headers.get("x-ms-meta-" + k) != v for k, v in meta.items())):
            raise ValueError("Private input metadata does not bind this VM and registration")
    raw = transport.get_small(url, dict(headers, **{"If-Match": etag}), INPUT_SIZE)
    if len(raw) != INPUT_SIZE or transport.sha(raw) != INPUT_SHA:
        raise ValueError("Historical input failed conditional readback")
    return raw, etag


def command(image, snapshot, audit, output):
    args = transport.docker_command(image, snapshot, audit, output)
    args[args.index(transport.WORKER)] = WORKER
    args[args.index("/audit/decision_batch.py")] = "/audit/historical_batch.py"
    return args


def validate_seal(raw, binding):
    if not 0 < len(raw) <= transport.MAX_SEAL:
        raise ValueError("Invalid historical seal size")
    seal = json.loads(raw)
    if (seal.get("run_id") != RUN_ID or seal.get("input_sha256") != binding["input_sha256"]
            or seal.get("runner_sha256") != binding["runner_sha256"]
            or seal.get("protocol_sha256") != binding["protocol_sha256"]
            or seal.get("image") != binding["image"] or seal.get("native_calls") != 24):
        raise ValueError("Historical seal does not match the registered program")
    rows = seal.get("rows")
    if (not isinstance(rows, list) or len(rows) != 24 or len({row["id"] for row in rows}) != 24
            or any(row["native_calls"] != 1 or row["completion_tokens"] != 1 for row in rows)):
        raise ValueError("Expected one native decision for each of the 24 invoices")


def infer(image, snapshot, raw, marker, binding, cutoff):
    with tempfile.TemporaryDirectory(prefix="private-", dir=HERE) as temporary:
        audit = Path(temporary) / "audit"
        output = Path(temporary) / "out"
        audit.mkdir()
        for filename in SOURCES.values():
            os.link(HERE / filename, audit / filename)
        (audit / "input.json").write_bytes(raw)
        (audit / "input.json").chmod(0o444)
        audit.chmod(0o555)
        output.mkdir(mode=0o700)
        os.chown(output, 65534, 65534)
        remaining = (cutoff - datetime.now(timezone.utc)).total_seconds()
        if remaining <= 0:
            raise RuntimeError("The historical generation deadline has passed")
        with marker.open("x", encoding="ascii") as started:
            started.write(INPUT_SHA)
        begin = time.monotonic()
        subprocess.run(command(image, snapshot, audit, output), check=True, timeout=min(20 * 60, remaining),
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elapsed = round(time.monotonic() - begin, 3)
        if datetime.now(timezone.utc) >= cutoff:
            raise RuntimeError("Historical result arrived after the guest cutoff")
        result = output / "sealed.json"
        if result.is_symlink() or not result.is_file() or not 0 < result.stat().st_size <= transport.MAX_SEAL:
            raise ValueError("Incomplete historical inference")
        seal = result.read_bytes()
        validate_seal(seal, binding)
        return seal, elapsed


def stage(infra, release, client):
    if infra.REGISTRY != release.IMAGE.split("/")[0]:
        raise ValueError("Unexpected inference registry")
    infra.IMAGE = release.IMAGE
    print("FOSTER_HISTORICAL24_PREPARING", flush=True)
    begin = time.monotonic()
    infra.prepare(client)
    if (infra.STATE / "ready").read_text().strip() != release.IMAGE:
        raise ValueError("VM is prepared for a different image")
    scratch = Path((infra.STATE / "scratch-path").read_text().strip()).resolve(strict=True)
    if not scratch.is_mount() or scratch == Path("/") or shutil.disk_usage(scratch).total < 175 * 1024 ** 3:
        raise ValueError("Dedicated local Azure scratch is unavailable")
    physical = subprocess.check_output(["lscpu", "--parse=CORE,SOCKET"], text=True)
    if len({row for row in physical.splitlines() if row and not row.startswith("#")}) != 24:
        raise ValueError("Expected 24 physical cores")
    setup = round(time.monotonic() - begin, 3)
    print("FOSTER_HISTORICAL24_STAGING", flush=True)
    before_stage = time.monotonic()
    snapshot, source = release.stage(scratch, client, transport.ACCOUNT)
    return snapshot, {"setup_s": setup, "staging_s": round(time.monotonic() - before_stage, 3),
                      "checkpoint_source": source}


def process_once(infra, release, client, raw, url, headers, binding):
    folder = HERE / RUN_ID
    folder.mkdir(mode=0o700, exist_ok=True)
    with (folder / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            remote = transport.get_small(url, headers, 2 * transport.MAX_SEAL)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        else:
            transport.check_result(remote, binding)
            validate_seal(base64.b64decode(json.loads(remote)["sealed_base64"], validate=True), binding)
            return
        saved = folder / "result.json"
        if not saved.exists():
            marker = folder / "started"
            if marker.exists():
                raise RuntimeError("Prior historical inference lacks a seal")
            cutoff = arm_cutoff(binding["stop_at_utc"])
            snapshot, timing = stage(infra, release, client)
            print("FOSTER_HISTORICAL24_RUNNING", flush=True)
            seal, seconds = infer(release.IMAGE, snapshot, raw, marker, binding, cutoff)
            result = dict(binding, **timing, manifest_sha256=release.MANIFEST_SHA, profile="cpu-bf16",
                          threads=24, network="none", batch_s=seconds, guest_cutoff_utc=cutoff.isoformat(),
                          sealed_sha256=transport.sha(seal),
                          sealed_base64=base64.b64encode(seal).decode("ascii"))
            temporary = folder / "result.new"
            temporary.write_bytes(json.dumps(result, separators=(",", ":"), allow_nan=False).encode())
            temporary.replace(saved)
        encoded = saved.read_bytes()
        transport.check_result(encoded, binding)
        transport.put_verified(url, headers, encoded)


def main(client, run_id, expected, registration, stop_at):
    import guest as release
    import infra_guest as infra

    identities(client, run_id, expected, registration)
    if os.geteuid() != 0 or HERE != REMOTE:
        raise RuntimeError("Use the disposable historical study VM")
    os.umask(0o077)
    vm_id = instance_id(infra)
    headers = {"Authorization": "Bearer " + infra.imds_token(client, "https://storage.azure.com/"),
               "x-ms-version": "2023-11-03"}
    transport.check_exchange(headers, infra.PREFIX + "/snapshot-manifest.json")
    url = f"{transport.CONTAINER}/selfhost/size70/historical24/{run_id}"
    raw, etag = read_input(url + "/input.json", headers, vm_id, registration)
    binding = {"run_id": run_id, "input_sha256": expected, "registration_sha256": registration,
               "dataset_id": DATASET, "vm_id": vm_id, "input_etag": etag, "image": release.IMAGE,
               "stop_at_utc": stop_at,
               **{key: transport.sha((HERE / name).read_bytes()) for key, name in SOURCES.items()}}
    process_once(infra, release, client, raw, url + "/result.json", headers, binding)
    print("FOSTER_HISTORICAL24_SEALED", flush=True)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception as error:
        print("FOSTER_HISTORICAL24_FAILED=" + type(error).__name__, file=sys.stderr, flush=True)
        raise SystemExit(1)
