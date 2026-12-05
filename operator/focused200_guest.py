"""Run the fixed 200-invoice competition forecasts on the registered Azure VM."""

import base64
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from uuid import UUID

import decision_guest as transport
import historical_guest as historical


HERE = Path(__file__).resolve().parent
REMOTE = Path("/run/apertus70-vm/focused200")
STATE = Path("/var/lib/foster70/focused200")
RUN_ID = "6e5e80c1-b753-4875-909e-bea168740a35"
DATASET = "focused200"
PREFIX = f"{transport.CONTAINER}/selfhost/size70/{DATASET}/{RUN_ID}/"
WORKER = "foster70-focused200"
SERVICE = "foster-apertus70-focused200.service"
TIMER = "foster70-focused200-cutoff"
LIMIT = {"input": 2 * 1024**2, "binding": 1024**2, "result": 2 * 1024**2}
SOURCE_FILES = {"runner_sha256": "focused200_batch.py", "inputs_source_sha256": "focused200_inputs.py",
                "focused200_protocol_sha256": "focused200_protocol.json", "stream_source_sha256": "focused200_stream.py",
                "shared_runner_sha256": "decision_batch.py", "shared_inputs_sha256": "decision_inputs.py",
                "protocol_sha256": "decision_protocol.json"}


def require(condition, error):
    if not condition:
        raise ValueError(error)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def validate_identifiers(client, run, input_sha, binding_sha, registration):
    transport.validate_ids(client, run, input_sha)
    require(run == RUN_ID and all(re.fullmatch(r"[0-9a-f]{64}", v) for v in (binding_sha, registration)),
            "Incorrect focused competition registration")


def arm_deadline(stop_at, timer_record=None):
    stop = datetime.fromisoformat(stop_at)
    require(stop.utcoffset() == timedelta(0) and 6 < (stop - datetime.now(timezone.utc)).total_seconds() <= 46 * 60,
            "Expired or invalid absolute generation deadline")
    cutoff = (stop - timedelta(seconds=5)).replace(microsecond=0)
    if timer_record is not None and timer_record.exists():
        require(timer_record.read_bytes() == cutoff.isoformat().encode(), "Previously armed generation deadline changed")
        active = subprocess.run(["systemctl", "is-active", "--quiet", TIMER + ".timer"], timeout=5)
        if active.returncode == 0:
            requested = cutoff.strftime("%a %Y-%m-%d %H:%M:%S UTC")
            actual = subprocess.check_output(["systemctl", "show", TIMER + ".timer", "-p",
                                             "NextElapseUSecRealtime", "--value"], text=True, timeout=5,
                                            env=dict(os.environ, LC_ALL="C", TZ="UTC")).strip()
            require(actual == requested, "Live guest timer differs from its original UTC cutoff")
            return cutoff
    kill = (f"/usr/bin/systemctl kill --signal=KILL {SERVICE} || true; "
            f"/usr/bin/docker rm -f {WORKER} foster70-stage >/dev/null 2>&1 || true")
    subprocess.run(["systemd-run", "--quiet", "--unit=" + TIMER,
                    "--on-calendar=" + cutoff.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "--timer-property=AccuracySec=1ms", "--timer-property=RandomizedDelaySec=0",
                    "/bin/sh", "-c", kill], check=True, timeout=8)
    subprocess.run(["systemctl", "is-active", "--quiet", TIMER + ".timer"], check=True, timeout=5)
    if timer_record is not None:
        install(timer_record, cutoff.isoformat().encode(), 0o400)
    return cutoff


def read_private(request, deadline, byte_limit=0):
    delay = 1
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("Private exchange read timed out")
        try:
            with transport.AZURE.open(request, timeout=left) as response:
                require(response.status == 200, "Unexpected private exchange response")
                return response.headers, response.read(byte_limit) if byte_limit else b""
        except urllib.error.HTTPError as error:
            if error.code not in (408, 429, 500, 502, 503, 504):
                raise
        except (TimeoutError, urllib.error.URLError):
            pass
        time.sleep(max(0, min(delay, deadline - time.monotonic())))
        delay = min(4, delay * 2)


def blob_version(url, headers, limit, metadata=None, expected_etag=None, timeout_s=20):
    deadline = time.monotonic() + timeout_s
    header, _ = read_private(urllib.request.Request(url, headers=headers, method="HEAD"), deadline)
    size = int(header.get("Content-Length", "0"))
    tag = header.get("ETag", "")
    actual = {k.lower()[10:]: v for k, v in header.items() if k.lower().startswith("x-ms-meta-")}
    require(0 < size <= limit and re.fullmatch(r'"0x[0-9A-Fa-f]+"', tag)
            and (expected_etag is None or tag == expected_etag) and (metadata is None or metadata == actual),
            "Unexpected private transfer size, ETag or VM metadata")
    get = urllib.request.Request(url, headers=dict(headers, **{"If-Match": tag}))
    received, raw = read_private(get, deadline, size + 1)
    require(received.get("ETag") == tag and len(raw) == size, "Incomplete or changed conditional read")
    return raw, tag, actual


def checked_blob(url, headers, expected, limit, metadata):
    raw, etag, _ = blob_version(url, headers, limit, metadata)
    require(transport.sha(raw) == expected, "Private input digest differs")
    return raw, etag


def docker_command(image, snapshot, audit, out, vm_id, binding_sha, *, stream=None):
    require(str(UUID(vm_id)) == vm_id and re.fullmatch(r"[a-f0-9]{64}", binding_sha), "Invalid native identity")
    command = transport.docker_command(image, snapshot, audit, out)
    command[command.index(transport.WORKER)] = WORKER
    start = command.index("--entrypoint")
    command[start:start] = ["--env", "FOSTER_AZURE_VM_ID=" + vm_id]
    native = ["/audit/focused200_batch.py", "--snapshot", "/model", "--protocol", "/audit/decision_protocol.json",
              "--threads", "24", "--output", "/out/sealed.json", "--journal", "/out/journal"]
    if stream is None:
        native += ["--input", "/audit/input.json", "--binding", "/audit/binding.json", "--binding-sha256", binding_sha]
    else:
        native += ["--initial", "/audit/initial.json", "--initial-sha256", binding_sha, "--inbox", "/audit/inbox",
                   "--expires-utc", stream]
    return command[:command.index(image) + 1] + native


def check_seal(raw, binding):
    require(0 < len(raw) <= LIMIT["result"], "Unbounded native seal")
    seal = json.loads(raw)
    keys = ("run_id", "input_sha256", "binding_sha256", "runner_sha256", "protocol_sha256", "image")
    require(all(seal.get(k) == binding[k] for k in keys) and seal["run_id"] == RUN_ID
            and seal["native_runner_sha256"] == binding["shared_runner_sha256"]
            and seal["vm_id_sha256"] == transport.sha(canonical(binding["vm_id"]))
            and type(seal["native_calls"]) is type(seal["row_count"]) is int
            and seal["native_calls"] == seal["row_count"] == 200 and seal["training"] is False
            and type(seal["rows"]) is list and len(seal["rows"]) == 200, "Incorrect focused native run")
    ids = set()
    for row in seal["rows"]:
        ident = row["id"]
        require(isinstance(ident, str) and re.fullmatch(r"doc-[0-9a-f]{12}", ident) and ident not in ids
                and type(row["native_calls"]) is type(row["completion_tokens"]) is int
                and row["native_calls"] == row["completion_tokens"] == 1
                and row["forecast_sha256"] == transport.sha(canonical({k: v for k, v in row.items()
                                                                     if k != "forecast_sha256"})),
                "Invalid or duplicate native decision")
        ids.add(ident)


def check_outer(encoded, binding):
    value = json.loads(encoded)
    require(all(value.get(k) == v for k, v in binding.items()), "Recovered result belongs to a different run")
    seal = base64.b64decode(value["sealed_base64"], validate=True)
    require(transport.sha(seal) == value["sealed_sha256"], "Recovered seal digest differs")
    check_seal(seal, binding)


def put_result(url, headers, raw):
    require(0 < len(raw) <= LIMIT["result"], "Result envelope exceeds its registered limit")
    put = dict(headers, **{"x-ms-blob-type": "BlockBlob", "If-None-Match": "*", "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            try:
                with transport.AZURE.open(urllib.request.Request(url, data=raw, headers=put, method="PUT"),
                                          timeout=20) as response:
                    require(response.status == 201, "Unexpected result creation response")
            except urllib.error.HTTPError as error:
                if error.code != 412:
                    raise
            downloaded, _, _ = blob_version(url, headers, LIMIT["result"])
            require(downloaded == raw, "Native result changed during conditional readback")
            return
        except urllib.error.HTTPError as error:
            if error.code not in (408, 429, 500, 502, 503, 504) or attempt == 3:
                raise
        except (TimeoutError, urllib.error.URLError):
            if attempt == 3:
                raise
        time.sleep(2 ** attempt)


def install(path, raw, mode=0o444):
    require(not path.is_symlink(), "Unexpected native input link")
    with tempfile.NamedTemporaryFile(dir=path.parent) as pending:
        pending.write(raw)
        pending.flush()
        os.fsync(pending.fileno())
        os.chmod(pending.name, mode)
        try:
            os.link(pending.name, path)
        except FileExistsError:
            require(path.is_file() and path.read_bytes() == raw, "A persisted native artifact changed")


def ready_folders(folder):
    audit, out = folder / "audit", folder / "out"
    audit.mkdir(mode=0o755, exist_ok=True)
    audit.chmod(0o755)
    for name in SOURCE_FILES.values():
        install(audit / name, (HERE / name).read_bytes())
    out.mkdir(mode=0o700, exist_ok=True)
    require(audit.resolve(strict=True) == audit and out.resolve(strict=True) == out, "Unsafe guest mount")
    os.chown(out, 65534, 65534)
    return audit, out


def stage(infra, release, client):
    require(infra.REGISTRY == release.IMAGE.split("/")[0], "Unexpected event registry")
    infra.IMAGE = release.IMAGE
    begin = time.monotonic()
    print("FOSTER_FOCUSED200_PREPARING", flush=True)
    infra.prepare(client)
    require((infra.STATE / "ready").read_text().strip() == release.IMAGE, "Incorrect prepared service image")
    scratch = Path((infra.STATE / "scratch-path").read_text().strip()).resolve(strict=True)
    cores = subprocess.check_output(["lscpu", "--parse=CORE,SOCKET"], text=True)
    require(scratch.is_mount() and scratch != Path("/") and shutil.disk_usage(scratch).total >= 175 * 1024**3
            and len({r for r in cores.splitlines() if r and not r.startswith("#")}) == 24, "Incorrect isolated CPU VM")
    setup = time.monotonic() - begin
    print("FOSTER_FOCUSED200_STAGING", flush=True)
    begin = time.monotonic()
    snapshot, source = release.stage(scratch, client, transport.ACCOUNT)
    return snapshot, {"setup_s": round(setup, 3), "staging_s": round(time.monotonic() - begin, 3),
                      "checkpoint_source": source}


def run_model(command, cutoff):
    remaining = (cutoff - datetime.now(timezone.utc)).total_seconds()
    require(remaining > 0, "No generation time remains")
    begin = time.monotonic()
    print("FOSTER_FOCUSED200_RUNNING", flush=True)
    subprocess.run(command, check=True, timeout=remaining, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
    require(datetime.now(timezone.utc) < cutoff, "Focused native completion missed its deadline")
    return round(time.monotonic() - begin, 3)


def streamed_model(infra, client, fields, initial, audit, out, folder, snapshot, cutoff):
    from focused200_relay import relay_packets

    inbox = audit / "inbox"
    inbox.mkdir(mode=0o755, exist_ok=True)
    inbox.chmod(0o755)
    versions = folder / "private-versions"
    versions.mkdir(mode=0o700, exist_ok=True)
    require(inbox.resolve(strict=True) == inbox and versions.resolve(strict=True) == versions,
            "Unsafe native inbox or receipt directory")
    args = docker_command(fields["image"], snapshot, audit, out, fields["vm_id"],
                          fields["initial_sha256"], stream=cutoff.isoformat())
    require(datetime.now(timezone.utc) < cutoff, "No native time remains")
    begin = time.monotonic()
    print("FOSTER_FOCUSED200_RUNNING", flush=True)
    native = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def remaining():
        require(native.poll() is None, "Native process exited before the final input was delivered")
        return max(0.0, (cutoff - datetime.now(timezone.utc)).total_seconds())

    def fetch(key, *, max_bytes, expected_etag, timeout_s):
        require(re.fullmatch(r"(?:input|binding|stream/(?:00(?:0[1-9]|1[0-8])|final))\.json", key) is not None
                and 0 < max_bytes <= 8 * 1024**2 and 0 < timeout_s <= 30, "Invalid private inbox object")
        try:
            return blob_version(PREFIX + key, auth_headers(infra, client), max_bytes, expected_etag=expected_etag,
                                timeout_s=timeout_s)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise FileNotFoundError("Private inbox object is pending") from None
            raise

    try:
        final = relay_packets(inbox, binding=fields, initial=initial, fetch=fetch, remaining=remaining,
                              versions=versions)
        install(folder / "final-bindings.json", canonical(final), 0o400)
        left = (cutoff - datetime.now(timezone.utc)).total_seconds()
        require(left > 0 and native.wait(timeout=left) == 0, "Native process failed or expired")
    finally:
        if native.poll() is None:
            try:
                subprocess.run(["docker", "rm", "-f", WORKER], timeout=10, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            finally:
                native.kill()
                native.wait(timeout=5)
    require(datetime.now(timezone.utc) < cutoff, "Focused native completion missed its deadline")
    return round(time.monotonic() - begin, 3), final


def make_result(infra, release, client, folder, fields, files, *, initial=None):
    cutoff = arm_deadline(fields["stop_at_utc"], folder / "absolute-cutoff")
    audit, out = ready_folders(folder)
    for kind, raw in files.items():
        install(audit / (kind + ".json"), raw)
    snapshot, timing = stage(infra, release, client)
    if initial is None:
        args = docker_command(release.IMAGE, snapshot, audit, out, fields["vm_id"], fields["binding_sha256"])
        seconds = run_model(args, cutoff)
    else:
        seconds, final = streamed_model(infra, client, fields, initial, audit, out, folder, snapshot, cutoff)
        fields = dict(fields, **final)
    path = out / "sealed.json"
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 65534 and 0 < info.st_size <= LIMIT["result"],
            "Expected the private native output")
    seal = path.read_bytes()
    check_seal(seal, fields)
    outer = dict(fields, **timing, guest_cutoff_utc=cutoff.isoformat(), threads=24, network="none",
                 profile="cpu-bf16", manifest_sha256=release.MANIFEST_SHA, batch_s=seconds,
                 sealed_base64=base64.b64encode(seal).decode("ascii"), sealed_sha256=transport.sha(seal))
    return canonical(outer)


def auth_headers(infra, client):
    return {"Authorization": "Bearer " + infra.imds_token(client, "https://storage.azure.com/"),
            "x-ms-version": "2023-11-03"}


def run_guest_once(infra, release, client, fields, files, *, initial=None):
    folder = STATE / RUN_ID
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(folder.resolve(strict=True) == folder and folder.stat().st_uid == 0, "Invalid persistent run directory")
    with (folder / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(folder / "guest-identity.json", canonical(fields), 0o400)
        url = PREFIX + "result.json"
        try:
            existing, _, _ = blob_version(url, auth_headers(infra, client), LIMIT["result"])
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        else:
            if initial is not None:
                fields = dict(fields, **json.loads((folder / "final-bindings.json").read_bytes()))
            check_outer(existing, fields)
            return
        saved = folder / "result.json"
        if not saved.exists():
            if initial is None:
                result = make_result(infra, release, client, folder, fields, files)
            else:
                result = make_result(infra, release, client, folder, fields, files, initial=initial)
            install(saved, result, 0o400)
        require(not saved.is_symlink() and 0 < saved.stat().st_size <= LIMIT["result"], "Invalid persisted result")
        raw = saved.read_bytes()
        if initial is not None:
            fields = dict(fields, **json.loads((folder / "final-bindings.json").read_bytes()))
        check_outer(raw, fields)
        put_result(url, auth_headers(infra, client), raw)


def main(*argv):
    import guest as release
    import infra_guest as infra

    early = argv[0] == "stream"
    if early:
        _, client, run, initial_sha, registration, stop_at = argv
        validate_identifiers(client, run, initial_sha, initial_sha, registration)
    else:
        client, run, input_sha, binding_sha, registration, stop_at = argv
        validate_identifiers(client, run, input_sha, binding_sha, registration)
    require(os.geteuid() == 0 and HERE == REMOTE, "Use the private focused campaign VM")
    os.umask(0o077)
    vm = historical.instance_id(infra)
    auth = auth_headers(infra, client)
    transport.check_exchange(auth, infra.PREFIX + "/snapshot-manifest.json")
    fields = {"run_id": run, "vm_id": vm, "dataset_id": DATASET, "registration_sha256": registration,
              "image": release.IMAGE, "stop_at_utc": stop_at,
              **{k: transport.sha((HERE / v).read_bytes()) for k, v in SOURCE_FILES.items()}}
    meta = {"runid": run, "vmid": vm, "datasetid": DATASET, "registrationsha256": registration}
    if early:
        fields["initial_sha256"] = initial_sha
        initial_meta = dict(meta, kind="initial", initialsha256=initial_sha, bodysha256=initial_sha)
        initial = blob_version(PREFIX + "initial.json", auth, LIMIT["binding"], metadata=initial_meta)
        require(transport.sha(initial[0]) == initial_sha,
                "Initial stream roster differs from its registered authority")
        fields["initial_etag"] = initial[1]
        run_guest_once(infra, release, client, fields, {"initial": initial[0]}, initial=initial)
    else:
        fields.update(input_sha256=input_sha, binding_sha256=binding_sha)
        meta.update(inputsha256=input_sha, bindingsha256=binding_sha)
        files = {}
        for kind, digest in (("input", input_sha), ("binding", binding_sha)):
            files[kind], fields[kind + "_etag"] = checked_blob(PREFIX + kind + ".json", auth, digest, LIMIT[kind],
                                                               dict(meta, kind=kind))
        run_guest_once(infra, release, client, fields, files)
    print("FOSTER_FOCUSED200_SEALED", flush=True)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception as error:
        print("FOSTER_FOCUSED200_FAILED=" + type(error).__name__, file=sys.stderr, flush=True)
        raise SystemExit(1)
