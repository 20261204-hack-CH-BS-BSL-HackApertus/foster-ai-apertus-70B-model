"""Transport a complete, registered 200-invoice study to its single authorized private VM."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import fcntl
import gzip
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import time

import decision_control as base
import historical_control as historical


HERE = Path(__file__).resolve().parent
STUDY = "focused200"
TAG = "foster-70b-focused200-20261205"
RUN = "6e5e80c1-b753-4875-909e-bea168740a35"
SCOPE = "focused_competition_test_200"
REMOTE = "/run/apertus70-vm/focused200"
PREFIX = f"selfhost/size70/focused200/{RUN}/"
RESERVATION = "8ed78cf78d187fffa18dd59c0d5b76afba12bf1a63e3c96766ae2e9a64b5238d"
COMPETITION = "d8b9d6cc80cf06a08429d8827184a6ca8a74254a88c947ed43c8ac20ba8ed815"
EXECUTION_ORDER = "85c1b4cbd13bee80d9fb65adc0e1030d37a66c4b8f2d7d4eb470f21a2053edb4"
NATIVE = "c472088a2e98321b9081de2b2a2ce71e75ffc6b4d9f9e3b6958ff0a01642b93f"
INFERENCE = "f539be8b581ed62c4ce65a7fb31b98c19244f56aed96cf01c0d82653be0d7d37"
COHORT = "cb1691d21fef914ed596cd5555a05d90a2c947a94f392f31c8117f0bf5f11d73"
PDF_ORDER = "6ca0ab291fc4bd587dab9b0b2f111acc5480d8f12c865f5b9e5b08bdd9c11866"
LIMITS = {"input": 2 * 1024**2, "binding": 1024**2, "result": 2 * 1024**2}
PROGRAMS = {"runner_sha256": "focused200_batch.py", "inputs_source_sha256": "focused200_inputs.py",
            "focused200_protocol_sha256": "focused200_protocol.json", "shared_runner_sha256": "decision_batch.py",
            "shared_inputs_sha256": "decision_inputs.py", "protocol_sha256": "decision_protocol.json",
            "stream_source_sha256": "focused200_stream.py"}
DEPLOYED = ("operator/focused200_guest.py", "operator/focused200_relay.py", "operator/historical_guest.py",
            "operator/decision_guest.py")
CONTROLLERS = ("operator/focused200_control.py", "operator/focused200_stream_control.py",
               "operator/historical_control.py", "operator/decision_control.py")
BINDING_FIELDS = (
    "input_sha256", "ledger_sha256", "cohort_sha256", "order_sha256", "pdf_order_sha256",
    "source_release_sha256", "plan_sha256", "organizer_manifest_sha256", "organizer_template_sha256",
    "original_checkpoint_set_sha256", "source_full_manifest_sha256", "source_test_manifest_sha256",
    "source_test_packet_sha256", "ordered_case_witnesses_sha256", "ordered_logical_inputs_sha256",
    "ordered_prompts_sha256", "inference_protocol_sha256", "model_descriptor_sha256",
    "source_frozen_sha256", "focused_submission_sha256",
)
REFERENCES = {"id", "pdf_sha256", "extraction_sha256", "flags_sha256"}
FORECAST = REFERENCES | {"prompt_sha256", "input_ids_sha256", "prompt_tokens", "completion_tokens", "native_calls",
                         "native_answer", "generated_token_id", "disposition", "generation_s", "forecast_sha256"}
require, read_file, etag = historical.require, historical.read_file, historical.etag


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value):
    return base.sha(canonical(value))


def digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def prompt_digest(row, protocol):
    payload = canonical({"extraction": row["extraction"], "ledger": row["ledger"]}).decode()
    return fingerprint([{"role": "system", "content": protocol["system"]},
                        {"role": "user", "content": protocol["user_prefix"] + payload}])


def bounded(path, maximum):
    require(path.resolve(strict=True) == path and path.is_file() and 0 < path.stat().st_size <= maximum,
            "Private artifact has an unexpected location or size.")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, "Private artifact size changed.")
    return data


def registered_sources(root, scratch, pin):
    require(digest(pin) and base.sha(read_file(scratch / "operator/attempt-id.json")) == RESERVATION
            and base.sha(read_file(scratch / "competition-protocol.json")) == COMPETITION,
            "Incorrect registration, reservation, or competition protocol.")
    registration = read_file(scratch / "registration.json")
    require(base.sha(registration) == pin, "Full registration digest differs.")
    spec = base.parsed(registration)["transport"]
    expected = dict(run_id=RUN, dataset_id=STUDY, image=base.IMAGE, competition_protocol_sha256=COMPETITION)
    require(all(spec.get(k) == v for k, v in expected.items()), "Transport registration differs.")
    sources = base.source_files(root)
    for name in (*PROGRAMS.values(), *DEPLOYED, *CONTROLLERS):
        data = read_file(HERE.parent / name)
        require(base.sha(data) == spec["source_sha256"].get(name), "A registered operator or native source changed.")
        if name not in CONTROLLERS:
            sources[Path(name).name] = data
    require(base.sha(sources["decision_batch.py"]) == NATIVE and base.sha(sources["decision_protocol.json"]) == INFERENCE,
            "Inference protocol or native generator changed.")
    return spec, sources


def registered(root, scratch, pin):
    spec, sources = registered_sources(root, scratch, pin)
    require(spec.get("mode", "full") == "full", "Use the registered initial stream for this campaign.")
    files = {kind: bounded(scratch / f"inputs/{kind}.json", LIMITS[kind]) for kind in ("input", "binding")}
    require(all(base.sha(v) == spec[k + "_sha256"] for k, v in files.items()), "Private input or binding changed.")
    packet, native = (base.parsed(files[name]) for name in ("input", "binding"))
    protocol = base.parsed(sources["decision_protocol.json"])
    check_packet(packet, native, protocol, len(files["input"]))
    require(native["cohort_sha256"] == spec["cohort_sha256"] == native["order_sha256"] == COHORT
            and native["pdf_order_sha256"] == PDF_ORDER and native["input_sha256"] == spec["input_sha256"]
            and native["model_descriptor_sha256"] == base.sha(sources["focused200_protocol.json"]),
            "Registered cohort or normalized input commitment differs.")
    binding = dict(run_id=RUN, dataset_id=STUDY, image=base.IMAGE, input_sha256=spec["input_sha256"],
                   binding_sha256=spec["binding_sha256"], registration_sha256=pin,
                   **{k: base.sha(sources[v]) for k, v in PROGRAMS.items()})
    return files, sources, binding, packet, native, protocol


def check_packet(packet, native, protocol, byte_count):
    require(set(packet) == {"schema", "run_id", "rows"} and type(packet["schema"]) is int and packet["schema"] == 1
            and packet["run_id"] == RUN and type(packet["rows"]) is list and len(packet["rows"]) == 200,
            "Expected a complete registered 200-row projection.")
    require(set(native) == {"schema", "run_id", "scope", "row_count", "input_bytes", *BINDING_FIELDS}
            and type(native["schema"]) is int and native["schema"] == 1 and native["run_id"] == RUN
            and native["scope"] == SCOPE and type(native["row_count"]) is int and native["row_count"] == 200
            and type(native["input_bytes"]) is int and native["input_bytes"] == byte_count
            and all(digest(native[k]) for k in BINDING_FIELDS) and native["input_sha256"] == fingerprint(packet)
            and native["inference_protocol_sha256"] == INFERENCE, "Incomplete or mismatched native binding.")
    for row in packet["rows"]:
        require(set(row) == REFERENCES | {"extraction", "ledger"} and type(row["id"]) is str
                and re.fullmatch(r"doc-[0-9a-f]{12}", row["id"]) and digest(row["pdf_sha256"])
                and row["extraction_sha256"] == fingerprint(row["extraction"])
                and row["flags_sha256"] == fingerprint(row["ledger"]), "Invalid focused row reference.")
    ids = [row["id"] for row in packet["rows"]]
    require(len(set(ids)) == 200 and native["order_sha256"] == fingerprint(ids)
            and native["cohort_sha256"] == fingerprint(sorted(ids))
            and native["pdf_order_sha256"] == fingerprint([[row["id"], row["pdf_sha256"]] for row in packet["rows"]])
            and native["ordered_logical_inputs_sha256"] == fingerprint([
                fingerprint({"extraction": row["extraction"], "ledger": row["ledger"]}) for row in packet["rows"]])
            and native["ordered_prompts_sha256"] == fingerprint([prompt_digest(row, protocol) for row in packet["rows"]]),
            "Focused cohort, sample order or registered prompts changed.")


def check_lease(scratch, pin, vm_id):
    infra = scratch / "infra"
    require(not any((infra / name).exists() for name in historical.STOP_FILES), "Campaign generation has stopped.")
    started_raw, route_raw = (read_file(infra / name) for name in ("started.json", "route-verified.json"))
    started, route, ready = base.parsed(started_raw), base.parsed(route_raw), base.parsed(read_file(infra / "ready.json"))
    require(all(v.get("run_id") == TAG and v.get("batch_uuid") == RUN for v in (started, route, ready))
            and started["registration_sha256"] == route["registration_sha256"] == pin
            and ready["vm_id"] == route["vm_id"] == vm_id and route["started_sha256"] == base.sha(started_raw)
            and ready["route_receipt_sha256"] == base.sha(route_raw)
            and route["operator_sha256"] == base.sha(read_file(infra / "route_check.py"))
            and route["service_tag_cache_sha256"] == started["service_tag_cache_sha256"]
            and started["stop_at_utc"] == ready["stop_at_utc"] and route["started_at_utc"] == started["started_at_utc"],
            "Signed generation and route readiness differ.")
    begin, stop = historical.utc(started["started_at_utc"]), historical.utc(historical.stop_time(started["stop_at_utc"]))
    require(begin <= historical.utc(route["verified_at_utc"]) <= historical.utc(ready["at_utc"])
            <= datetime.now(timezone.utc) < stop <= begin + timedelta(hours=1), "Generation interval expired or changed.")
    require(route["storage_primary_region"] == route["region"] == "swedencentral"
            and route["vm_size"] == "Standard_E48ds_v6" and route["storage_hostname"] == historical.ACCOUNT_HOST
            and route["endpoint_state"] == "Succeeded" and route["service_endpoint"] == "Microsoft.Storage"
            and route["direct_public_ip"] is None and route["network_route_table_attached"] is False
            and route["matching_routes"] and all(r["next_hop"].lower() == "virtualnetworkserviceendpoint"
                                                for r in route["matching_routes"]), "Unexpected private storage route.")
    supervisor = base.parsed(read_file(infra / "work/supervisor.json"))
    require(supervisor["batch_uuid"] == RUN and 0 <= time.monotonic() - supervisor["monotonic"] <= 20
            and type(supervisor["pid"]) is int and supervisor["pid"] > 1, "No live campaign supervisor.")
    os.kill(supervisor["pid"], 0)
    return dict(vm_id=vm_id, run_id=RUN, registration_sha256=pin, started_sha256=base.sha(started_raw),
                route_sha256=base.sha(route_raw), stop_at_utc=historical.stop_time(started["stop_at_utc"]))


def fresh_target(scratch, pin, dest):
    client, vm_id = base.vm_identity()
    actual = base.azure("vm", "show", "-g", base.GROUP, "-n", base.VM,
                        "--query", "{vm_id:vmId,run_tag:tags.foster_run}")
    require(actual == {"vm_id": vm_id, "run_tag": TAG}, "Azure VM generation or study tag changed.")
    base.immutable(dest / "vm.json", base.encoded(check_lease(scratch, pin, vm_id)))
    return client, vm_id


def fetch(name, work, limit):
    if base.blob("exists", name, "--query", "exists") is False:
        return None
    props = base.blob("show", name, "--query", "properties.{size:contentLength,etag:etag}")
    require(type(props["size"]) is int and 0 < props["size"] <= limit, "Private blob exceeds its registered limit.")
    original = etag(props["etag"])
    path = work / name.rsplit("/", 1)[1]
    base.blob("download", name, "--if-match", original, "--file", str(path), "--start-range", "0",
              "--end-range", str(props["size"] - 1), "--overwrite", "true", "--no-progress", "--query", "null")
    raw = bounded(path, limit)
    require(len(raw) == props["size"], "Incomplete private blob download.")
    return raw, original


def metadata(kind, binding):
    return dict(runid=RUN, vmid=binding["vm_id"], datasetid=STUDY, registrationsha256=binding["registration_sha256"],
                inputsha256=binding["input_sha256"], bindingsha256=binding["binding_sha256"], kind=kind)


def ensure_object(kind, raw, current, dest, work, *, upload):
    require(kind in ("input", "binding") and 0 < len(raw) <= LIMITS[kind]
            and base.sha(raw) == current[kind + "_sha256"], "Unexpected private upload bytes.")
    name = PREFIX + kind + ".json"
    meta = metadata(kind, current)
    receipt = dest / (kind + "-version.json")
    version = fetch(name, work, LIMITS[kind])
    if version is None:
        if not upload:
            return None
        require(not receipt.exists(), "Registered original blob has disappeared.")
        path = work / ("upload-" + kind + ".json")
        path.write_bytes(raw)
        created = etag(base.blob("upload", name, "--file", str(path), "--if-none-match", "*", "--overwrite", "false",
                           "--metadata", *(f"{k}={v}" for k, v in meta.items()), "--content-type", "application/json",
                           "--no-progress", "--query", "etag"))
        base.immutable(receipt, base.encoded(dict(meta, etag=created)))
        version = fetch(name, work, LIMITS[kind])
        require(version is not None, "Registered upload disappeared before conditional readback.")
    require(receipt.is_file(), "Found an object with no first-upload ETag receipt.")
    original = etag(version[1])
    props = base.blob("show", name, "--query", "{metadata:metadata,etag:properties.etag}")
    require(read_file(receipt) == base.encoded(dict(meta, etag=original)) and version[0] == raw
            and props["metadata"] == meta and etag(props["etag"]) == original,
            "Private blob bytes, metadata, or first observed ETag changed.")
    return original


def verify_result(version, binding, dest, packet, native_binding, protocol, stream_context=None):
    raw, result_etag = version
    require(0 < len(raw) <= LIMITS["result"], "Result envelope exceeds the registered transfer limit.")
    outer = base.parsed(raw)
    cutoff = (historical.utc(binding["stop_at_utc"]) - timedelta(seconds=5)).replace(microsecond=0)
    expected = dict(binding, profile="cpu-bf16", threads=24, network="none", manifest_sha256=base.MANIFEST,
                    guest_cutoff_utc=cutoff.isoformat())
    require(all(outer.get(k) == v for k, v in expected.items()) and type(outer.get("threads")) is int
            and outer["checkpoint_source"] in ("cached", "downloaded")
            and all(nonnegative(outer[k]) for k in ("setup_s", "staging_s", "batch_s")), "Invalid guest attestation.")
    seal_raw = base64.b64decode(outer["sealed_base64"], validate=True)
    require(0 < len(seal_raw) <= LIMITS["result"] and base.sha(seal_raw) == outer["sealed_sha256"],
            "Sealed result digest differs.")
    seal = base.parsed(seal_raw)
    check_packet(packet, native_binding, protocol, len(canonical(packet)))
    require(fingerprint(packet) == binding["input_sha256"] and fingerprint(native_binding) == binding["binding_sha256"],
            "Private packet or native binding no longer matches the envelope.")
    native_header = dict(native_binding, binding_sha256=binding["binding_sha256"], runner_sha256=binding["runner_sha256"],
                         native_runner_sha256=NATIVE, protocol_sha256=INFERENCE, vm_id_sha256=fingerprint(binding["vm_id"]),
                         model="swiss-ai/Apertus-v1.5-70B", revision="b212ebf8758bcd8200cc26b83a3f14759a94aa56",
                         image=base.IMAGE, checkpoint_manifest_sha256=base.MANIFEST, profile="cpu-bf16", threads=24,
                         native_calls=200, answer_token_ids={"N": 1078, "Y": 1089}, training=False)
    require(all(canonical(seal.get(k)) == canonical(v) for k, v in native_header.items())
            and type(seal.get("rows")) is list and len(seal["rows"]) == 200 and nonnegative(seal.get("load_s")),
            "Sealed native cohort, count, model, or VM differs.")
    require(historical.utc(seal["started_utc"]) <= historical.utc(seal["sealed_utc"]) < cutoff,
            "Native result falls outside its generation deadline.")
    if stream_context is not None:
        import focused200_stream_control as escrow
        escrow.verify_receipts(outer, dest, binding)
        roster, cases, pieces = stream_context
        escrow.verify_schedule(seal, binding, roster, packet, cases, pieces)
        expected.update(initial_etag=outer["initial_etag"], prefix_receipts=outer["prefix_receipts"],
                        execution_schedule_sha256=seal["execution_schedule_sha256"])
    for row, source in zip(seal["rows"], packet["rows"], strict=True):
        require(set(row) == FORECAST and all(row[k] == source[k] for k in REFERENCES)
                and row["prompt_sha256"] == prompt_digest(source, protocol) and digest(row["input_ids_sha256"])
                and type(row["prompt_tokens"]) is int and 0 < row["prompt_tokens"] <= protocol["max_input_tokens"]
                and type(row["native_calls"]) is type(row["completion_tokens"]) is type(row["generated_token_id"]) is int
                and row["native_calls"] == row["completion_tokens"] == 1 and nonnegative(row["generation_s"])
                and (row["native_answer"], row["generated_token_id"], row["disposition"]) in
                    {("Y", 1089, "pay"), ("N", 1078, "not_pay")}
                and row["forecast_sha256"] == fingerprint({k: v for k, v in row.items() if k != "forecast_sha256"}),
                "Forecast differs from the registered input, prompt or one-token decision.")
    record = dict(expected, native_calls=200, row_count=200, cohort_sha256=native_binding["cohort_sha256"],
                  result_etag=etag(result_etag), sealed_sha256=base.sha(seal_raw), transport_envelope_sha256=base.sha(raw),
                  **{k: outer[k] for k in ("checkpoint_source", "setup_s", "staging_s", "batch_s")})
    base.immutable(dest / "result-version.json", base.encoded(record))
    base.immutable(dest / "sealed.json", seal_raw)
    base.immutable(dest / "transport.json", base.encoded(record))
    return record


def launch_script(sources, client, binding):
    stream = "initial_sha256" in binding
    keys = ("initial_sha256", "registration_sha256") if stream else ("input_sha256", "binding_sha256", "registration_sha256")
    require(base.canonical_uuid(client) == client and binding["run_id"] == RUN and all(digest(binding[k]) for k in keys),
            "Invalid dispatch identity.")
    stop = historical.stop_time(binding["stop_at_utc"])
    marker = fingerprint({"binding": binding, "sources": {name: base.sha(data) for name, data in sources.items()}})
    unit, worker = "foster-apertus70-focused200", "foster70-focused200"
    lines = ["set -eu", "umask 077", f"install -d -m 0700 /run/apertus70-vm {REMOTE}",
             f"exec 9>{REMOTE}/dispatch.lock", "flock -x 9",
             f"if test -f {REMOTE}/dispatch; then test \"$(cat {REMOTE}/dispatch)\" = '{marker}'; "
             f"test \"$(systemctl show -p LoadState --value {unit}.service)\" = loaded; "
             "echo FOCUSED200_DISPATCHED; exit 0; fi"]
    for name, content in sources.items():
        require(re.fullmatch(r"[a-z0-9_.-]+", name), "Invalid registered operator source name.")
        target = f"{REMOTE}/{name}"
        packed = base64.b64encode(gzip.compress(content, mtime=0)).decode()
        lines.extend([f"printf '%s' '{packed}' | base64 -d | gzip -dc > {target}.new",
                      f"echo '{base.sha(content)}  {target}.new' | sha256sum -c - >/dev/null",
                      f"chmod 0444 {target}.new && mv {target}.new {target}"])
    arguments = (["stream"] if stream else []) + [client, RUN, *(binding[k] for k in keys), stop]
    args = " ".join("'" + v + "'" for v in arguments)
    lines.extend([f"install -m 0444 {REMOTE}/prepare-disk.sh /run/apertus70-vm/prepare-disk.sh",
                  f"printf '%s\\n' '{marker}' > {REMOTE}/dispatch",
                  f"systemd-run --unit={unit} --property=RuntimeMaxSec=60min --property=TimeoutStopSec=15s "
                  f"--property='ExecStopPost=-/usr/bin/docker rm -f {worker} foster70-stage' "
                  f"--property=WorkingDirectory={REMOTE} /usr/bin/python3 -u {REMOTE}/focused200_guest.py {args}",
                  "echo FOCUSED200_DISPATCHED"])
    return "\n".join(lines) + "\n"


def exchange(action, scratch, dest, work, files, sources, binding, packet, native, protocol):
    if action == "start":
        client, _ = fresh_target(scratch, binding["registration_sha256"], dest)
    lease = base.parsed(read_file(dest / "vm.json"))
    require(lease["run_id"] == RUN and lease["registration_sha256"] == binding["registration_sha256"],
            "VM registration differs.")
    current = dict(binding, vm_id=lease["vm_id"], stop_at_utc=historical.stop_time(lease["stop_at_utc"]))
    result = fetch(PREFIX + "result.json", work, LIMITS["result"])
    available = {}
    for kind in ("input", "binding"):
        observed = ensure_object(kind, files[kind], current, dest, work, upload=action == "start" and result is None)
        receipt = dest / f"{kind}-version.json"
        if observed:
            available[kind] = observed
        if receipt.is_file():
            props = base.parsed(read_file(receipt))
            require(props == dict(metadata(kind, current), etag=etag(props["etag"])), "Local version receipt changed.")
            current[kind + "_etag"] = props["etag"]
    if result:
        require(all(kind + "_etag" in current for kind in files), "Missing original upload ETags.")
        verify_result(result, current, dest, packet, native, protocol)
    elif action == "collect":
        raise base.OperatorError("The complete focused seal is pending.")
    elif action == "start":
        require(len(available) == 2 and not (dest / "sealed.json").exists(), "The focused transport is incomplete.")
        require(check_lease(scratch, binding["registration_sha256"], lease["vm_id"]) == lease,
                "VM generation, route, or native deadline changed after transfer.")
        script = work / "dispatch.sh"
        script.write_text(launch_script(sources, client, current))
        reply = base.azure("vm", "run-command", "invoke", "-g", base.GROUP, "-n", base.VM, "--command-id",
                           "RunShellScript", "--scripts", "@" + str(script), "--query", "value[].message")
        require(any("FOCUSED200_DISPATCHED" in message.splitlines() for message in reply), "Guest dispatch unacknowledged.")
        base.immutable(dest / "submitted.json", base.encoded(current))
        return "submitted"
    if action == "cleanup":
        if not result and not (dest / "transport.json").is_file():
            require(not base.azure("vm", "list", "-g", base.GROUP, "--query", f"[?name=='{base.VM}'].name"),
                    "Wait for verified VM retirement before discarding an unsealed run.")
        if result:
            available["result"] = etag(result[1])
        for kind in ("input", "binding", "result"):
            key = PREFIX + kind + ".json"
            if kind in available:
                base.blob("delete", key, "--if-match", available[kind], "--query", "null")
            require(base.blob("exists", key, "--query", "exists") is False, "Private cleanup not confirmed.")
        base.immutable(dest / "closed.json", base.encoded({"run_id": RUN, "registration_sha256": binding["registration_sha256"]}))
        return "cleaned"
    return "collected"


def operate(action, scratch, run_id, input_path, registration_sha):
    root = Path.cwd().resolve(strict=True)
    expected = root / "tmp" / TAG
    require(action in ("start", "collect", "cleanup") and scratch.resolve(strict=True) == expected
            and input_path.resolve(strict=True) == expected / "inputs/input.json" and run_id == RUN
            and HERE == root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator",
            "Incorrect action, project, registered input, or run UUID.")
    files, sources, binding, packet, native, protocol = registered(root, expected, registration_sha)
    dest = expected / RUN
    require(not dest.is_symlink(), "Unsafe focused campaign directory.")
    if action == "start":
        dest.mkdir(mode=0o700, exist_ok=True)
    require(dest.is_dir(), "No local record for this campaign.")
    with (dest / "control.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=dest) as temporary:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "start":
            base.immutable(dest / "binding.json", base.encoded(binding))
            if any((dest / name).exists() for name in ("submitted.json", "transport.json", "closed.json")):
                return "previously submitted or closed"
        else:
            require(read_file(dest / "binding.json") == base.encoded(binding), "Local campaign registration changed.")
        base.private_storage()
        return exchange(action, expected, dest, Path(temporary), files, sources, binding, packet, native, protocol)


EXPORT = Path("tmp/pending-placement/foster-delivery-20261205/entry-run/focused-exploratory-candidate/"
              "downstream-inputs/export")


def projector():
    # Import the same source-only custody checks used by the offline native process.
    require(base.sha(read_file(HERE.parent / "model.py")) ==
            "8a26c336dd69c5adef28235c8b3acfc680688723ebf022a66cfed95b91547998", "Model descriptor changed.")
    if str(HERE.parent) not in sys.path:
        sys.path.insert(0, str(HERE.parent))
    import focused200_stream
    return focused200_stream


def authorized_piece(inbox, roster, initial_sha, previous_sha, sequence, owner_sha, export, reader):
    require(type(sequence) is int and 1 <= sequence <= 18 and digest(owner_sha), "Expected owner-confirmed shard release.")
    raw = bounded(inbox / f"{sequence:04}.json", LIMITS["input"])
    result = reader.next_piece(inbox, sequence, previous_sha, roster, initial_sha)
    require(result is not None, "A registered immutable shard has not been published.")
    rows, cases, shard, body_sha = result
    piece = base.parsed(raw)
    require(type(shard) is int and 0 <= shard < 18 and piece["source_outer_sha256"] == owner_sha
            and base.sha(bounded(export / f"shards/{shard:02}.json", LIMITS["input"])) == owner_sha
            and fingerprint(piece["outer"]) == owner_sha and body_sha == base.sha(raw),
            "Shard failed independent source-owner or private publication verification.")
    return raw, dict(shard=shard, rows=rows, cases=cases, body_sha256=body_sha)


def published_pieces(inbox, roster, initial_sha, records, dest, export, reader):
    previous, pieces, shards = initial_sha, [], set()
    for entry in records:
        if entry["kind"] in ("initial", "final"):
            continue
        sequence = len(pieces) + 1
        owner = base.parsed(read_file(dest / f"owner-{sequence:04}.json"))
        _, piece = authorized_piece(inbox, roster, initial_sha, previous, sequence, owner["source_outer_sha256"], export, reader)
        require(entry["kind"] == f"chunk{sequence:04}" and entry["body_sha256"] == piece["body_sha256"]
                and owner == {"source_outer_sha256": owner["source_outer_sha256"], "body_sha256": piece["body_sha256"]}
                and piece["shard"] not in shards, "Published shard versions or original release receipts changed.")
        shards.add(piece["shard"])
        pieces.append(piece)
        previous = piece["body_sha256"]
    return pieces


def authorized_final(inbox, initial_sha, owner_sha, export, reader):
    require(digest(owner_sha), "Expected the independently confirmed full source digest.")
    final = reader.full_ready(inbox, initial_sha)
    require(final is not None, "The complete focused source is pending.")
    packet, native, binding_sha, cases = final
    owner_raw = bounded(export / "full/manifest.json", LIMITS["input"])
    require(base.sha(owner_raw) == owner_sha == native["source_full_manifest_sha256"], "Full source-owner digest differs.")

    def load_cas(key):
        require(digest(key), "Invalid immutable content address.")
        return bounded(export / "objects" / key, LIMITS["input"])

    original_roster = bounded(export / "roster/test.json", LIMITS["input"])
    expected, expected_native = reader.inputs.build_final(owner_raw, owner_sha, load_cas, original_roster)
    files = {kind: bounded(inbox / f"{kind}.json", LIMITS[kind]) for kind in ("input", "binding")}
    require(canonical(expected) == files["input"] == canonical(packet)
            and canonical(expected_native) == files["binding"] == canonical(native) and base.sha(files["binding"]) == binding_sha,
            "Final normalized files differ from the independently authorized full source.")
    return files, packet, native, cases


def dispatch_stream(sources, client, current, work):
    script = work / "dispatch.sh"
    script.write_text(launch_script(sources, client, current))
    reply = base.azure("vm", "run-command", "invoke", "-g", base.GROUP, "-n", base.VM, "--command-id",
                       "RunShellScript", "--scripts", "@" + str(script), "--query", "value[].message")
    require(any("FOCUSED200_DISPATCHED" in message.splitlines() for message in reply), "Guest dispatch unacknowledged.")


def stream_exchange(action, scratch, dest, work, start_binding, sources, inbox, initial_raw, roster, reader, sequence, owner_sha):
    import focused200_stream_control as escrow
    pin = start_binding["registration_sha256"]
    if action == "start":
        client, _ = fresh_target(scratch, pin, dest)
    lease = base.parsed(read_file(dest / "vm.json"))
    require(lease["run_id"] == RUN and lease["registration_sha256"] == pin, "VM enrollment differs.")
    subject = dict(start_binding, vm_id=lease["vm_id"], stop_at_utc=historical.stop_time(lease["stop_at_utc"]))
    initial_sha = subject["initial_sha256"]
    if action in ("start", "feed", "finalize"):
        require(check_lease(scratch, pin, subject["vm_id"]) == lease and not (dest / "closed.json").exists(),
                "Cannot publish after generation or route closure.")
    if action == "start":
        first = escrow.publish("initial", initial_raw, initial_sha, subject, dest, work)
        require(check_lease(scratch, pin, subject["vm_id"]) == lease, "Generation changed after initial readback.")
        dispatch_stream(sources, client, dict(subject, initial_etag=first["etag"]), work)
        base.immutable(dest / "submitted.json", base.encoded(subject))
        return "submitted"
    history = escrow.history(dest, subject)
    require(history and history[0]["kind"] == "initial", "Missing original initial version.")
    export = scratch.parent.parent / EXPORT
    pieces = published_pieces(inbox, roster, initial_sha, history, dest, export, reader)
    if action in ("feed", "finalize"):
        require((dest / "submitted.json").is_file() and escrow.observe("initial", subject, dest, work) == history[0],
                "Cannot feed an unacknowledged worker or a different original initial object.")
    if action == "feed":
        require(history[-1]["kind"] != "final" and type(sequence) is int and 1 <= sequence <= len(pieces) + 1,
                "Unexpected shard sequence after terminal or a gap.")
        prev = initial_sha if sequence == 1 else pieces[sequence - 2]["body_sha256"]
        raw, piece = authorized_piece(inbox, roster, initial_sha, prev, sequence, owner_sha, export, reader)
        if sequence <= len(pieces):
            require(piece["body_sha256"] == pieces[sequence - 1]["body_sha256"], "Original shard sequence changed.")
        else:
            require(piece["shard"] not in {p["shard"] for p in pieces}, "Source shard has already been published.")
        base.immutable(dest / f"owner-{sequence:04}.json",
                       base.encoded(dict(source_outer_sha256=owner_sha, body_sha256=piece["body_sha256"])))
        escrow.publish(f"chunk{sequence:04}", raw, piece["body_sha256"], subject, dest, work)
        return "shard transferred"
    final_owner = dest / "final-owner.json"
    if action == "finalize":
        require(digest(owner_sha), "Supply the independent full source digest.")
    elif final_owner.is_file():
        owner_sha = base.parsed(read_file(final_owner))["source_full_manifest_sha256"]
    elif action == "collect":
        raise base.OperatorError("Full source has not been authorized.")
    else:
        require(action == "cleanup" and not base.azure("vm", "list", "-g", base.GROUP, "--query", f"[?name=='{base.VM}'].name")
                and all(base.blob("exists", PREFIX + name + ".json", "--query", "exists") is False
                        for name in ("input", "binding", "result")), "Wait for verified unsealed retirement.")
        escrow.cleanup_versions(subject, dest, work)
        base.immutable(dest / "closed.json", base.encoded(start_binding))
        return "cleaned"
    files, packet, native, cases = authorized_final(inbox, initial_sha, owner_sha, export, reader)
    current = dict(subject, input_sha256=base.sha(files["input"]), binding_sha256=base.sha(files["binding"]),
                   initial_etag=history[0]["etag"])
    # Compare early native material with every corresponding final case before releasing the terminal pointer.
    for piece in pieces:
        positions = [i for i, row in enumerate(roster) if row["shard"] == piece["shard"]]
        require(canonical(piece["rows"]) == canonical([packet["rows"][i] for i in positions])
                and piece["cases"] == [cases[i] for i in positions], "Final source contradicts an earlier shard.")
    version_record = dict(source_full_manifest_sha256=owner_sha, input_sha256=current["input_sha256"],
                          binding_sha256=current["binding_sha256"], initial_sha256=initial_sha)
    base.immutable(final_owner, base.encoded(version_record))
    available = {}
    for kind in ("input", "binding"):
        observed = ensure_object(kind, files[kind], current, dest, work, upload=action == "finalize")
        if observed:
            available[kind] = observed
        path = dest / f"{kind}-version.json"
        if path.is_file():
            props = base.parsed(read_file(path))
            require(props == dict(metadata(kind, current), etag=etag(props["etag"])), "Original full-pair ETag changed.")
            current[kind + "_etag"] = props["etag"]
    if action == "finalize":
        require(len(available) == 2 and check_lease(scratch, pin, subject["vm_id"]) == lease,
                "VM deadline or verified complete-pair publication changed.")
        marker = bounded(inbox / "final.json", LIMITS["binding"])
        escrow.publish("final", marker, base.sha(marker), subject, dest, work)
        return "terminal transferred"
    result = fetch(PREFIX + "result.json", work, LIMITS["result"])
    if result:
        require(history[-1]["kind"] == "final" and all(k + "_etag" in current for k in ("input", "binding")),
                "Missing terminal release or original full-pair ETags.")
        verify_result(result, current, dest, packet, native, base.parsed(sources["decision_protocol.json"]),
                      (roster, cases, pieces))
        available["result"] = etag(result[1])
    elif action == "collect":
        raise base.OperatorError("The complete focused seal is pending.")
    if action == "cleanup":
        require(result or (dest / "transport.json").is_file()
                or not base.azure("vm", "list", "-g", base.GROUP, "--query", f"[?name=='{base.VM}'].name"),
                "Wait for verified VM retirement before private source cleanup.")
        escrow.cleanup_versions(subject, dest, work)
        for kind in ("input", "binding", "result"):
            key = PREFIX + kind + ".json"
            if kind in available:
                base.blob("delete", key, "--if-match", available[kind], "--query", "null")
            require(base.blob("exists", key, "--query", "exists") is False, "Unconfirmed private object cleanup.")
        base.immutable(dest / "closed.json", base.encoded(start_binding))
        return "cleaned"
    return "collected"


def operate_stream(action, scratch, run_id, initial_path, pin, sequence=None, owner_sha=None):
    root = Path.cwd().resolve(strict=True)
    expected = root / "tmp" / TAG
    inbox = expected / "inputs/inbox"
    require(action in ("start", "feed", "finalize", "collect", "cleanup") and run_id == RUN
            and scratch.resolve(strict=True) == expected and initial_path.resolve(strict=True) == inbox / "initial.json"
            and HERE == root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator", "Unexpected stream scope.")
    require((action == "feed" and type(sequence) is int and 1 <= sequence <= 18 and digest(owner_sha))
            or (action == "finalize" and sequence is None and digest(owner_sha))
            or (action in ("start", "collect", "cleanup") and sequence is None and owner_sha is None),
            "Unexpected release arguments for this action.")
    spec, sources = registered_sources(root, expected, pin)
    require(spec.get("mode") == "stream" and spec.get("cohort_sha256") == COHORT
            and spec.get("execution_order_sha256") == base.sha(read_file(expected / "execution-order.json")) == EXECUTION_ORDER
            and digest(spec.get("initial_sha256")), "Incorrect immutable stream enrollment.")
    initial_sha = spec["initial_sha256"]
    raw = bounded(inbox / "initial.json", LIMITS["input"])
    require(base.sha(raw) == initial_sha, "Registered initial roster changed.")
    reader = projector()
    _, roster = reader.open_initial(inbox / "initial.json", initial_sha)
    start_binding = dict(run_id=RUN, dataset_id=STUDY, image=base.IMAGE, initial_sha256=initial_sha,
                         registration_sha256=pin, **{k: base.sha(sources[n]) for k, n in PROGRAMS.items()})
    dest = expected / RUN
    require(not dest.is_symlink(), "Unsafe focused campaign directory.")
    if action == "start":
        dest.mkdir(mode=0o700, exist_ok=True)
    require(dest.is_dir(), "No original registered stream state.")
    with (dest / "control.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=dest) as temp:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "start":
            base.immutable(dest / "binding.json", base.encoded(start_binding))
            if any((dest / n).exists() for n in ("submitted.json", "transport.json", "closed.json")):
                return "previously submitted or closed"
        else:
            require(read_file(dest / "binding.json") == base.encoded(start_binding), "Original stream enrollment changed.")
        base.private_storage()
        return stream_exchange(action, expected, dest, Path(temp), start_binding, sources, inbox, raw, roster,
                               reader, sequence, owner_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "feed", "finalize", "collect", "cleanup"))
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--registration-sha256", required=True)
    parser.add_argument("--sequence", type=int)
    parser.add_argument("--owner-sha256")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.input.name == "initial.json":
            print(operate_stream(args.action, args.scratch, args.run_id, args.input, args.registration_sha256,
                                 args.sequence, args.owner_sha256))
        else:
            require(not args.sequence and not args.owner_sha256, "Only the stream enrollment accepts source releases.")
            print(operate(args.action, args.scratch, args.run_id, args.input, args.registration_sha256))
    except base.OperatorError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
    except Exception as error:
        print("Focused transport failed (" + type(error).__name__ + ").", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
