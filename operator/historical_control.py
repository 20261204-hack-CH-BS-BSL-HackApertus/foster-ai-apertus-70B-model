"""Transfer one registered historical-24 batch to its verified disposable Azure VM."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import fcntl
import gzip
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

import decision_control as base


HERE = Path(__file__).resolve().parent
STUDY = "historical24"
TAG = "foster-70b-historical24-20261205"
RUN = "fa366b70-c913-40b7-8fe0-dccb81579bd8"
INPUT_SHA = "e30e9d1ff93666492c6ef1dbdc52bbabd93229031d02ff61fae98ae45d4b0a92"
COHORT_SHA = "964dca5d061fab87bf764e9b911756955ac99b5d2a1317180a798df054175bc7"
PLAN_SHA = "422c9ea2c47c4b4089b77128e5e21e62d6541b252a8c729d88136206df3d1847"
CRITERIA_SHA = "44d8df43132119056f42c2fab6cdf12a936c71a76d4478e458da6370a9b59602"
HISTORICAL_PROTOCOL = "1d41b2c93c67bc4c3fb8bbc97380abaf96d45adf10b2bdbde4f5e4ae5bc44be0"
RESERVATION = "352f7c2ec23899cb5d096abd10175d0fc235e790213f7f13ebd76257d51980f9"
GUEST_HELPER = "5eff81efa2269c1a7c191cbac80b30604cb8c2bbd3decb03976e5f3d0424a80e"
REMOTE = "/run/apertus70-vm/historical24"
PROGRAMS = {"runner_sha256": "historical_batch.py", "inputs_source_sha256": "historical_inputs.py",
            "protocol_sha256": "decision_protocol.json", "shared_runner_sha256": "decision_batch.py",
            "shared_inputs_sha256": "decision_inputs.py", "historical_protocol_sha256": "historical_protocol.json"}
REFERENCES = ("id", "pdf_sha256", "extraction_sha256", "flags_sha256")
STOP_FILES = ("generation-stop.json", "finish-request.json", "cleanup-verified.json")
Error = base.OperatorError


def require(condition, message):
    if not condition:
        raise Error(message)


def read_file(path):
    require(path.resolve(strict=True) == path and path.is_file(), "Unexpected project file path.")
    return path.read_bytes()


def read_input(path):
    raw = read_file(path)
    require(base.sha(raw) == INPUT_SHA, "Registered historical input changed.")
    return raw


def registered_sources(root, scratch, pin):
    require(re.fullmatch("[0-9a-f]{64}", pin), "Invalid registration digest.")
    raw = read_file(scratch / "registration.json")
    require(base.sha(raw) == pin and base.sha(read_file(scratch / "operator/attempt-id.json")) == RESERVATION,
            "Invalid full registration or reservation.")
    registration = base.parsed(raw)["transport"]
    expected = {"run_id": RUN, "dataset_id": STUDY, "input_sha256": INPUT_SHA, "cohort_sha256": COHORT_SHA,
                "evaluation_plan_sha256": PLAN_SHA, "evaluation_criteria_sha256": CRITERIA_SHA, "image": base.IMAGE}
    require(all(registration.get(k) == v for k, v in expected.items()), "Registration differs from historical study.")
    require(base.sha(read_file(scratch / "design/evaluation-plan.json")) == PLAN_SHA and
            base.sha(read_file(scratch / "design/evaluation-criteria.json")) == registration["evaluation_criteria_sha256"],
            "Registered decision criteria changed.")
    # The infrastructure and service-stage files were independently pinned by the eight-row transport.
    sources = base.source_files(root)
    require(base.sha(sources["decision_guest.py"]) == GUEST_HELPER, "The transport dependency changed.")
    for name in (*PROGRAMS.values(), "operator/historical_guest.py", "operator/historical_control.py"):
        content = read_file(HERE.parent / name)
        require(base.sha(content) == registration["source_sha256"].get(name), "A registered program changed.")
        if name != "operator/historical_control.py":
            sources[Path(name).name] = content
    require(base.sha(sources["historical_protocol.json"]) == HISTORICAL_PROTOCOL, "Historical protocol changed.")
    return sources


def bindings(sources, registration_sha):
    return {"run_id": RUN, "dataset_id": STUDY, "image": base.IMAGE, "input_sha256": INPUT_SHA,
            "registration_sha256": registration_sha, **{k: base.sha(sources[f]) for k, f in PROGRAMS.items()}}


def utc(text):
    stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    require(stamp.utcoffset() is not None, "Expected timezone-aware lifecycle evidence.")
    return stamp


def stop_time(value):
    stamp = utc(value)
    require(stamp.utcoffset() == timedelta(0), "The registered native stop must be UTC.")
    return stamp.astimezone(timezone.utc).isoformat()


def check_lease(scratch, registration_sha, instance):
    infra = scratch / "infra"
    require(not any((infra / name).exists() for name in STOP_FILES), "The supervisor has stopped this study.")
    started_raw = read_file(infra / "started.json")
    route_raw = read_file(infra / "route-verified.json")
    started, route = base.parsed(started_raw), base.parsed(route_raw)
    ready = base.parsed(read_file(infra / "ready.json"))
    now = datetime.now(timezone.utc)
    require(all(v.get("run_id") == TAG and v.get("batch_uuid") == RUN for v in (started, route, ready))
            and started["registration_sha256"] == route["registration_sha256"] == registration_sha
            and ready["vm_id"] == route["vm_id"] == instance
            and ready["route_receipt_sha256"] == base.sha(route_raw)
            and route["started_sha256"] == base.sha(started_raw)
            and route["operator_sha256"] == base.sha(read_file(infra / "route_check.py"))
            and route["service_tag_cache_sha256"] == started["service_tag_cache_sha256"]
            and started["started_at_utc"] == route["started_at_utc"]
            and started["stop_at_utc"] == ready["stop_at_utc"]
            and utc(started["started_at_utc"]) <= utc(route["verified_at_utc"]) <= utc(ready["at_utc"])
            <= now < utc(started["stop_at_utc"]), "Invalid, expired or mismatched route readiness.")
    require(route["storage_primary_region"] == route["region"] == "swedencentral"
            and route["vm_size"] == "Standard_E48ds_v6" and route["storage_hostname"] == ACCOUNT_HOST
            and route["endpoint_state"] == "Succeeded" and route["service_endpoint"] == "Microsoft.Storage"
            and route["direct_public_ip"] is None and route["network_route_table_attached"] is False
            and route["matching_routes"] and all(r["next_hop"].lower() == "virtualnetworkserviceendpoint"
                                                for r in route["matching_routes"]), "Unsafe registered storage route.")
    supervisor = base.parsed(read_file(infra / "work/supervisor.json"))
    require(supervisor["batch_uuid"] == RUN and 0 <= time.monotonic() - supervisor["monotonic"] <= 20,
            "The lifecycle supervisor heartbeat expired.")
    require(type(supervisor["pid"]) is int and supervisor["pid"] > 1, "Invalid lifecycle supervisor process.")
    os.kill(supervisor["pid"], 0)
    return {"vm_id": instance, "run_id": RUN, "registration_sha256": registration_sha,
            "started_sha256": base.sha(started_raw), "route_sha256": base.sha(route_raw),
            "stop_at_utc": stop_time(started["stop_at_utc"])}


ACCOUNT_HOST = base.ACCOUNT + ".blob.core.windows.net"


def fresh_target(scratch, pin, dest):
    client, instance = base.vm_identity()
    target = base.azure("vm", "show", "-g", base.GROUP, "-n", base.VM,
                        "--query", "{vm_id:vmId,run_tag:tags.foster_run}")
    require(target == {"vm_id": instance, "run_tag": TAG}, "Different Azure allocation or run tag.")
    base.immutable(dest / "vm.json", base.encoded(check_lease(scratch, pin, instance)))
    return client, instance


def etag(value):
    require(isinstance(value, str) and re.fullmatch(r'(?:0x[0-9A-Fa-f]+|"0x[0-9A-Fa-f]+")', value),
            "Expected an Azure Blob ETag.")
    return '"' + value.strip('"') + '"'


def metadata(binding):
    return {"runid": RUN, "vmid": binding["vm_id"], "inputsha256": binding["input_sha256"],
            "registrationsha256": binding["registration_sha256"], "datasetid": STUDY}


def observe_input(raw, version, properties, binding, dest):
    require(version is not None and raw == version[0] and base.sha(raw) == binding["input_sha256"]
            and properties["metadata"] == metadata(binding) and etag(properties["etag"]) == etag(version[1]),
            "Private input bytes, metadata, VM or ETag differ from registration.")
    original = etag(version[1])
    base.immutable(dest / "input-version.json", base.encoded(dict(metadata(binding), input_etag=original)))
    return original


def verify_result(version, binding, dest):
    raw, result_etag = version
    value = base.parsed(raw)
    expected = dict(binding)
    cutoff = (utc(binding["stop_at_utc"]) - timedelta(seconds=5)).replace(microsecond=0)
    expected.update(profile="cpu-bf16", threads=24, network="none", manifest_sha256=base.MANIFEST,
                    guest_cutoff_utc=cutoff.isoformat())
    require(all(value.get(k) == v for k, v in expected.items()), "Result transport binding changed.")
    seal_raw = base64.b64decode(value["sealed_base64"], validate=True)
    require(base.sha(seal_raw) == value["sealed_sha256"], "Sealed output digest changed.")
    seal = base.parsed(seal_raw)
    packet = base.parsed(read_input(dest.parent / "inputs/input.json"))
    header = {k: binding[k] for k in ("run_id", "input_sha256", "runner_sha256", "protocol_sha256", "image")}
    header.update({k: packet[k] for k in ("cohort_sha256", "ledger_sha256", "source_predictions_sha256", "source_evidence_sha256")})
    header.update(checkpoint_manifest_sha256=base.MANIFEST, profile="cpu-bf16", threads=24, native_calls=24)
    header.update(model="swiss-ai/Apertus-v1.5-70B", revision="b212ebf8758bcd8200cc26b83a3f14759a94aa56",
                  answer_token_ids={"N": 1078, "Y": 1089})
    require(all(seal.get(k) == v for k, v in header.items()) and seal.get("training") is False
            and type(seal.get("native_calls")) is int and len(seal["rows"]) == len(packet["rows"]) == 24,
            "Sealed cohort or model differs.")
    require(utc(seal["started_utc"]) <= utc(seal["sealed_utc"]) < cutoff, "Native seal falls outside its deadline.")
    for row, source in zip(seal["rows"], packet["rows"], strict=True):
        record = {k: v for k, v in row.items() if k != "forecast_sha256"}
        fingerprint = base.sha(json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                                          allow_nan=False).encode())
        require(all(row[k] == source[k] for k in REFERENCES)
                and type(row["native_calls"]) is type(row["completion_tokens"]) is int
                and row["native_calls"] == row["completion_tokens"] == 1
                and (row["native_answer"], row["generated_token_id"], row["disposition"])
                    in {("Y", 1089, "pay"), ("N", 1078, "not_pay")}
                and row["forecast_sha256"] == fingerprint, "Sealed rows differ from registered inputs or calls.")
    result_record = dict(expected, result_etag=etag(result_etag), sealed_sha256=base.sha(seal_raw),
                         transport_envelope_sha256=base.sha(raw))
    result_record.update({k: value[k] for k in ("checkpoint_source", "setup_s", "staging_s", "batch_s")})
    base.immutable(dest / "result-version.json", base.encoded(result_record))
    base.immutable(dest / "sealed.json", seal_raw)
    base.immutable(dest / "transport.json", base.encoded(result_record))
    return result_record


def launch_script(sources, client, binding):
    deadline = stop_time(binding["stop_at_utc"])
    marker = base.sha(base.encoded({"binding": binding, "sources": {k: base.sha(v) for k, v in sources.items()}}))
    lines = ["set -eu", "umask 077", f"install -d -m 0700 /run/apertus70-vm {REMOTE}",
             f"exec 9>{REMOTE}/dispatch.lock", "flock -x 9",
             f"if test -f {REMOTE}/dispatch; then test \"$(cat {REMOTE}/dispatch)\" = '{marker}'; "
             "echo HISTORICAL24_DISPATCHED; exit 0; fi"]
    for name, raw in sources.items():
        require(re.fullmatch(r"[a-z0-9_.-]+", name), "Invalid operator bundle filename.")
        target = f"{REMOTE}/{name}"
        payload = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
        lines.extend([f"printf '%s' '{payload}' | base64 -d | gzip -dc > {target}.new",
                      f"echo '{base.sha(raw)}  {target}.new' | sha256sum -c - >/dev/null",
                      f"chmod 0444 {target}.new && mv {target}.new {target}"])
    lines.extend([f"install -m 0444 {REMOTE}/prepare-disk.sh /run/apertus70-vm/prepare-disk.sh",
                  f"printf '%s\\n' '{marker}' > {REMOTE}/dispatch",
                  "systemd-run --unit=foster-apertus70-historical24 --property=RuntimeMaxSec=40min "
                  "--property=TimeoutStopSec=30s --property='ExecStopPost=-/usr/bin/docker rm -f foster70-historical24 foster70-stage' "
                  f"--property=WorkingDirectory={REMOTE} /usr/bin/python3 -u {REMOTE}/historical_guest.py "
                  f"'{client}' '{RUN}' '{binding['input_sha256']}' '{binding['registration_sha256']}' '{deadline}'",
                  "echo HISTORICAL24_DISPATCHED"])
    return "\n".join(lines) + "\n"


def input_receipt(dest, binding):
    saved = base.parsed(read_file(dest / "input-version.json"))
    require(all(saved.get(k) == v for k, v in metadata(binding).items()), "Stored input-version binding differs.")
    return etag(saved["input_etag"])


def exchange(action, scratch, dest, work, sources, binding, raw):
    prefix = f"selfhost/size70/historical24/{RUN}/"
    input_key, result_key = prefix + "input.json", prefix + "result.json"
    if action == "start":
        client, instance = fresh_target(scratch, binding["registration_sha256"], dest)
    vm_binding = base.parsed(read_file(dest / "vm.json"))
    if action == "start":
        require(vm_binding["vm_id"] == instance, "Verified lifecycle VM changed.")
    instance = vm_binding["vm_id"]
    binding = dict(binding, vm_id=instance, stop_at_utc=stop_time(vm_binding["stop_at_utc"]))
    version = base.fetch(input_key, work)
    result = base.fetch(result_key, work)
    if action == "start" and not result and not version:
        require(not (dest / "input-version.json").exists(), "Original input version has disappeared.")
        path = work / "upload.json"
        path.write_bytes(raw)
        created = base.blob("upload", input_key, "--file", str(path), "--if-none-match", "*", "--overwrite", "false",
                            "--metadata", *(f"{k}={v}" for k, v in metadata(binding).items()),
                            "--content-type", "application/json", "--no-progress", "--query", "etag")
        base.immutable(dest / "input-version.json", base.encoded(dict(metadata(binding), input_etag=etag(created))))
        version = base.fetch(input_key, work)
        require(version and etag(created) == etag(version[1]), "Original upload ETag changed before readback.")
    if version:
        props = base.blob("show", input_key, "--query", "{metadata:metadata,etag:properties.etag}")
        binding["input_etag"] = observe_input(raw, version, props, binding, dest)
    elif result or (dest / "input-version.json").exists():
        binding["input_etag"] = input_receipt(dest, binding)
    if result:
        verify_result(result, binding, dest)
    elif action == "collect":
        raise Error("Historical seal is pending.")
    elif action == "start":
        require(version and not (dest / "sealed.json").exists(), "Submitted historical input or output disappeared.")
        require(check_lease(scratch, binding["registration_sha256"], instance) == vm_binding,
                "The registered VM, native deadline or route changed after private input transfer.")
        script = work / "dispatch.sh"
        script.write_text(launch_script(sources, client, binding))
        # The guest's persistent one-shot marker remains decisive if Azure loses the first acknowledgement.
        reply = base.azure("vm", "run-command", "invoke", "-g", base.GROUP, "-n", base.VM, "--command-id",
                           "RunShellScript", "--scripts", "@" + str(script), "--query", "value[].message")
        require(any("HISTORICAL24_DISPATCHED" in msg.splitlines() for msg in reply), "Guest dispatch unacknowledged.")
        base.immutable(dest / "submitted.json", base.encoded(binding))
        return "submitted"
    if action == "cleanup":
        if not result and not (dest / "transport.json").is_file():
            require(not base.azure("vm", "list", "-g", base.GROUP, "--query", f"[?name=='{base.VM}'].name"),
                    "Wait for verified VM retirement before removing an unsealed input.")
        for name, obj in ((input_key, version), (result_key, result)):
            if obj:
                base.blob("delete", name, "--if-match", etag(obj[1]), "--query", "null")
            require(base.blob("exists", name, "--query", "exists") is False, "Private cleanup not confirmed.")
        base.immutable(dest / "closed.json", base.encoded({"run_id": RUN, "registration_sha256": binding["registration_sha256"]}))
        return "cleaned"
    return "collected"


def operate(action, scratch, run_id, input_path, registration_sha):
    root = Path.cwd().resolve(strict=True)
    expected = root / "tmp" / TAG
    require(scratch.resolve(strict=True) == expected and input_path.resolve(strict=True) == expected / "inputs/input.json"
            and HERE == root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator"
            and base.canonical_uuid(run_id) == RUN, "Incorrect project, packet or registered UUID.")
    sources = registered_sources(root, expected, registration_sha)
    raw, binding = read_input(input_path.resolve(strict=True)), bindings(sources, registration_sha)
    dest = expected / RUN
    require(not dest.is_symlink(), "Unsafe historical run directory.")
    if action == "start":
        dest.mkdir(mode=0o700, exist_ok=True)
    require(dest.is_dir(), "No local run exists for this registration.")
    with (dest / "control.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=dest) as temp:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "start":
            base.immutable(dest / "binding.json", base.encoded(binding))
            if any((dest / name).exists() for name in ("submitted.json", "transport.json", "closed.json")):
                return "previously submitted or closed"
        else:
            require(read_file(dest / "binding.json") == base.encoded(binding), "Local immutable run differs.")
        base.private_storage()
        return exchange(action, expected, dest, Path(temp), sources, binding, raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "collect", "cleanup"))
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--registration-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(operate(args.action, args.scratch, args.run_id, args.input, args.registration_sha256))
    except Error as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
    except Exception as error:
        print("Historical control failed (" + type(error).__name__ + ").", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
