"""Transport checks using fictional bytes and mocked Azure versions."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import decision_control as shared
import historical_control as control


RUN = "fa366b70-c913-40b7-8fe0-dccb81579bd8"
VM = "24a21d67-d007-43a9-82b8-658e150ae309"
OTHER_VM = "74474858-745f-4496-91e9-fed292957fb4"
INPUT_ETAG = '"0x8DE001"'
RESULT_ETAG = '"0x8DE002"'
CHANGED_ETAG = '"0x8DE003"'
STOP_AT = "2026-12-05T11:33:00+00:00"
GUEST_CUTOFF = "2026-12-05T11:32:55+00:00"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


PROVENANCE = {key: digest(key.encode()) for key in
              ("source_predictions_sha256", "source_evidence_sha256", "cohort_sha256", "ledger_sha256")}
ROW_SOURCES = [
    {"id": f"doc-{index:012x}",
     **{key: digest(f"{index}-{key}".encode()) for key in ("pdf_sha256", "extraction_sha256", "flags_sha256")}}
    for index in range(24)
]
INPUT = canonical({"schema": 1, **PROVENANCE, "rows": ROW_SOURCES}).ljust(20281)


def binding():
    return {
        "run_id": RUN, "vm_id": VM, "dataset_id": "historical24", "input_sha256": digest(INPUT),
        "registration_sha256": digest(b"registration"), "input_etag": INPUT_ETAG, "image": shared.IMAGE,
        "stop_at_utc": STOP_AT,
        **{name: digest(name.encode()) for name in ("runner_sha256", "protocol_sha256", "inputs_source_sha256",
                                                     "shared_runner_sha256", "shared_inputs_sha256",
                                                     "historical_protocol_sha256")},
    }


def properties(current, etag=INPUT_ETAG):
    return {"etag": etag, "metadata": {"runid": current["run_id"], "vmid": current["vm_id"],
            "inputsha256": current["input_sha256"], "registrationsha256": current["registration_sha256"],
            "datasetid": current["dataset_id"]}}


def seal(current):
    rows = []
    for original in ROW_SOURCES:
        row = dict(original, native_calls=1, completion_tokens=1, prompt_tokens=400, generation_s=1.2,
                   prompt_sha256=digest(b"synthetic prompt"), input_ids_sha256=digest(b"synthetic tokens"),
                   disposition="pay", native_answer="Y", generated_token_id=1089)
        rows.append(dict(row, forecast_sha256=digest(canonical(row))))
    keys = ("run_id", "input_sha256", "protocol_sha256", "runner_sha256", "image")
    return {**{key: current[key] for key in keys}, **PROVENANCE, "checkpoint_manifest_sha256": shared.MANIFEST,
            "model": "swiss-ai/Apertus-v1.5-70B", "revision": "b212ebf8758bcd8200cc26b83a3f14759a94aa56",
            "schema": 1, "answer_token_ids": {"N": 1078, "Y": 1089},
            "started_utc": "2026-12-05T11:31:00+00:00", "sealed_utc": "2026-12-05T11:32:54.999999+00:00",
            "native_calls": 24, "rows": rows, "training": False, "threads": 24, "profile": "cpu-bf16"}


def envelope(current, inner=None):
    raw = shared.encoded(seal(current) if inner is None else inner)
    return dict(current, profile="cpu-bf16", threads=24, network="none", manifest_sha256=shared.MANIFEST,
                guest_cutoff_utc=GUEST_CUTOFF,
                checkpoint_source="downloaded", setup_s=2.3, staging_s=4.7, batch_s=31,
                sealed_sha256=digest(raw), sealed_base64=base64.b64encode(raw).decode())


class HistoricalControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.dest = root / RUN
        self.dest.mkdir()
        input_file = root / "inputs/input.json"
        input_file.parent.mkdir()
        input_file.write_bytes(INPUT)
        self.binding = binding()

    def test_registration_is_distinct_and_input_bytes_are_pinned(self):
        self.assertEqual(control.RUN, RUN)
        self.assertEqual(control.INPUT_SHA, "e30e9d1ff93666492c6ef1dbdc52bbabd93229031d02ff61fae98ae45d4b0a92")
        path = self.dest / "input.json"
        path.write_bytes(INPUT)
        with patch.object(control, "INPUT_SHA", digest(INPUT)):
            self.assertEqual(control.read_input(path), INPUT)
            mutated = bytearray(INPUT)
            mutated[-1] = ord("\n")
            path.write_bytes(mutated)
            with self.assertRaises(shared.OperatorError):
                control.read_input(path)

    def test_original_input_etag_survives_identical_replay_and_rejects_recreated_blob(self):
        current = self.binding
        control.observe_input(INPUT, (INPUT, INPUT_ETAG), properties(current), current, self.dest)
        control.observe_input(INPUT, (INPUT, INPUT_ETAG), properties(current), current, self.dest)
        with self.assertRaises(shared.OperatorError):
            control.observe_input(INPUT, (INPUT, CHANGED_ETAG), properties(current, CHANGED_ETAG), current, self.dest)

    def test_input_version_and_all_azure_metadata_must_match_before_attestation(self):
        current = self.binding
        for key in ("runid", "vmid", "registrationsha256", "inputsha256", "datasetid"):
            with self.subTest(key=key):
                props = properties(current)
                props["metadata"][key] = OTHER_VM
                with self.assertRaises(shared.OperatorError):
                    control.observe_input(INPUT, (INPUT, INPUT_ETAG), props, current, self.dest)
        for version in ((INPUT, CHANGED_ETAG), (b"another input", INPUT_ETAG)):
            with self.subTest(etag=version[1]), self.assertRaises(shared.OperatorError):
                control.observe_input(INPUT, version, properties(current), current, self.dest)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_vm_identity_cannot_be_replaced_even_with_matching_new_input_metadata(self):
        current = self.binding
        control.observe_input(INPUT, (INPUT, INPUT_ETAG), properties(current), current, self.dest)
        changed = dict(current, vm_id=OTHER_VM)
        with self.assertRaises(shared.OperatorError):
            control.observe_input(INPUT, (INPUT, INPUT_ETAG), properties(changed), changed, self.dest)

    def test_output_seal_is_replayable_and_result_etag_is_single_assignment(self):
        current = self.binding
        packet = envelope(current)
        raw = shared.encoded(packet)
        with patch.object(control, "INPUT_SHA", digest(INPUT)):
            control.verify_result((raw, RESULT_ETAG), current, self.dest)
            control.verify_result((raw, RESULT_ETAG), current, self.dest)
            self.assertEqual((self.dest / "sealed.json").read_bytes(),
                             base64.b64decode(packet["sealed_base64"], validate=True))
            with self.assertRaises(shared.OperatorError):
                control.verify_result((raw, CHANGED_ETAG), current, self.dest)

    def test_result_rejects_each_mismatched_observation_and_software_version(self):
        current = self.binding
        packet = envelope(current)
        for field in (*current, "manifest_sha256", "network", "threads", "profile", "sealed_sha256", "guest_cutoff_utc"):
            with self.subTest(field=field), patch.object(control, "INPUT_SHA", digest(INPUT)):
                changed = shared.encoded(dict(packet, **{field: "different"}))
                with self.assertRaises(shared.OperatorError):
                    control.verify_result((changed, RESULT_ETAG), current, self.dest)
        for missing in ("vm_id", "historical_protocol_sha256", "guest_cutoff_utc"):
            incomplete = {key: value for key, value in packet.items() if key != missing}
            with self.subTest(missing=missing), patch.object(control, "INPUT_SHA", digest(INPUT)):
                with self.assertRaises(shared.OperatorError):
                    control.verify_result((shared.encoded(incomplete), RESULT_ETAG), current, self.dest)
        self.assertFalse((self.dest / "sealed.json").exists())

    def test_fresh_target_prevents_a_different_allocation_from_inheriting_the_run(self):
        def lease(_scratch, pin, instance):
            return {"vm_id": instance, "run_id": RUN, "registration_sha256": pin, "stop_at_utc": STOP_AT}

        for vm_id, should_reject in ((VM, False), (OTHER_VM, True)):
            with (patch.object(shared, "vm_identity", return_value=(VM, vm_id)),
                  patch.object(shared, "azure", return_value={"vm_id": vm_id, "run_tag": control.TAG}),
                  patch.object(control, "check_lease", side_effect=lease)):
                if should_reject:
                    with self.assertRaises(shared.OperatorError):
                        control.fresh_target(self.dest.parent, "a" * 64, self.dest)
                else:
                    self.assertEqual(control.fresh_target(self.dest.parent, "a" * 64, self.dest), (VM, vm_id))
        self.assertEqual(json.loads((self.dest / "vm.json").read_bytes())["vm_id"], VM)

    def test_watchdog_readiness_requires_current_instance_fresh_heartbeat_and_approved_route(self):
        infra = self.dest / "infra"
        work = infra / "work"
        work.mkdir(parents=True)
        pin = self.binding["registration_sha256"]
        now = datetime.now(timezone.utc)
        at = lambda seconds: (now + timedelta(seconds=seconds)).isoformat()
        operator = b"mock Azure routes verifier"
        (infra / "route_check.py").write_bytes(operator)

        def save(name, data):
            raw = shared.encoded(data)
            (infra / name).write_bytes(raw)
            return digest(raw)

        for fault in (None, "wrong_vm", "nat", "expired", "changed_deadline", "stale_heartbeat", "stopped"):
            with self.subTest(fault=fault):
                run = {"run_id": control.TAG, "batch_uuid": RUN}
                start = dict(run, registration_sha256=pin, started_at_utc=at(-30),
                             stop_at_utc=at(-1 if fault == "expired" else 120), service_tag_cache_sha256="a" * 64)
                start_sha = save("started.json", start)
                route = dict(run, registration_sha256=pin, vm_id=VM, started_sha256=start_sha,
                             operator_sha256=digest(operator), service_tag_cache_sha256="a" * 64,
                             started_at_utc=at(-30), verified_at_utc=at(-20),
                             storage_primary_region="swedencentral", region="swedencentral",
                             vm_size="Standard_E48ds_v6", storage_hostname=control.ACCOUNT_HOST,
                             endpoint_state="Succeeded", service_endpoint="Microsoft.Storage", direct_public_ip=None,
                             network_route_table_attached=False, matching_routes=[
                                 {"next_hop": "Internet" if fault == "nat" else "VirtualNetworkServiceEndpoint"}])
                route_sha = save("route-verified.json", route)
                stop_at = at(180) if fault == "changed_deadline" else start["stop_at_utc"]
                save("ready.json", dict(run, route_receipt_sha256=route_sha, stop_at_utc=stop_at,
                                        at_utc=at(-10), vm_id=VM))
                save("work/supervisor.json", {"batch_uuid": RUN, "pid": 5,
                                              "monotonic": 0 if fault == "stale_heartbeat" else 119})
                if fault == "stopped":
                    save("generation-stop.json", {})
                with (patch.object(control.time, "monotonic", return_value=120),
                      patch.object(control.os, "kill") as probe):
                    if fault:
                        with self.assertRaises(shared.OperatorError):
                            control.check_lease(self.dest, pin, OTHER_VM if fault == "wrong_vm" else VM)
                        probe.assert_not_called()
                    else:
                        lease = control.check_lease(self.dest, pin, VM)
                        self.assertEqual(lease["route_sha256"], route_sha)
                        self.assertEqual(lease["stop_at_utc"], start["stop_at_utc"])
                        probe.assert_called_once_with(5, 0)

    def test_one_dispatch_sealed_collection_and_conditional_cleanup(self):
        root = self.dest.parent
        scratch = root / "tmp" / control.TAG
        input_path = scratch / "inputs/input.json"
        input_path.parent.mkdir(parents=True)
        input_path.write_bytes(INPUT)
        run_dir = scratch / RUN
        pin = self.binding["registration_sha256"]
        sources = {name: name.encode() for name in control.PROGRAMS.values()}
        blobs, uploads, dispatches, deleted = {}, [], [], []
        lease = {"vm_id": VM, "run_id": RUN, "registration_sha256": pin,
                 "started_sha256": digest(b"started"), "route_sha256": digest(b"route"), "stop_at_utc": STOP_AT}

        def fresh(_scratch, _pin, dest):
            shared.immutable(dest / "vm.json", shared.encoded(lease))
            return VM, VM

        def fake_blob(action, name, *args):
            self.assertTrue(name.startswith("selfhost/size70/historical24/" + RUN + "/"))
            kind = name.rsplit("/", 1)[-1]
            if action == "upload":
                self.assertNotIn(kind, blobs)
                self.assertEqual(args[args.index("--if-none-match") + 1], "*")
                self.assertEqual(args[args.index("--overwrite") + 1], "false")
                metadata = dict(s.split("=", 1) for s in args[args.index("--metadata") + 1:args.index("--content-type")])
                uploads.append(metadata)
                blobs[kind] = (Path(args[args.index("--file") + 1]).read_bytes(), INPUT_ETAG)
                return INPUT_ETAG
            if action == "show":
                return {"metadata": uploads[0], "etag": INPUT_ETAG}
            if action == "exists":
                return kind in blobs
            if action == "delete":
                self.assertTrue((run_dir / "sealed.json").is_file())
                self.assertEqual(args[args.index("--if-match") + 1], blobs[kind][1])
                deleted.append(kind)
                del blobs[kind]
                return None
            self.fail(f"Unexpected blob operation {action}")

        def fake_arm(*args):
            self.assertEqual(args[:3], ("vm", "run-command", "invoke"))
            script = Path(args[args.index("--scripts") + 1].removeprefix("@")).read_text()
            self.assertIn("foster-apertus70-historical24", script)
            self.assertIn("RuntimeMaxSec=40min", script)
            self.assertIn(pin, script)
            self.assertIn(RUN, script)
            self.assertIn(STOP_AT, script)
            self.assertNotIn(INPUT.decode(), script)
            self.assertNotIn(base64.b64encode(INPUT).decode(), script)
            dispatches.append(script)
            return ["HISTORICAL24_DISPATCHED"]

        def invoke(action):
            return control.operate(action, scratch, RUN, input_path, pin)

        with ExitStack() as context:
            for mock in (patch.object(Path, "cwd", return_value=root), patch.object(control, "INPUT_SHA", digest(INPUT)),
                         patch.object(control, "HERE", root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator"),
                         patch.object(control, "registered_sources", return_value=sources),
                         patch.object(control, "fresh_target", side_effect=fresh),
                         patch.object(control, "check_lease", return_value=lease),
                         patch.object(shared, "private_storage"), patch.object(shared, "azure", side_effect=fake_arm),
                         patch.object(shared, "blob", side_effect=fake_blob),
                         patch.object(shared, "fetch", side_effect=lambda name, _: blobs.get(name.rsplit("/", 1)[-1]))):
                context.enter_context(mock)
            self.assertEqual(invoke("start"), "submitted")
            self.assertEqual(invoke("start"), "previously submitted or closed")
            self.assertEqual((len(uploads), len(dispatches)), (1, 1))

            guest_binding = dict(control.bindings(sources, pin), vm_id=VM, input_etag=INPUT_ETAG, stop_at_utc=STOP_AT)
            self.assertEqual(uploads[0], properties(guest_binding)["metadata"])
            raw = shared.encoded(envelope(guest_binding))
            blobs["result.json"] = (raw, RESULT_ETAG)
            self.assertEqual(invoke("collect"), "collected")
            versions = json.loads((run_dir / "transport.json").read_bytes())
            self.assertEqual((versions["input_etag"], versions["result_etag"]), (INPUT_ETAG, RESULT_ETAG))
            self.assertEqual(versions["guest_cutoff_utc"], GUEST_CUTOFF)
            blobs["result.json"] = (raw, CHANGED_ETAG)
            with self.assertRaises(shared.OperatorError):
                invoke("cleanup")
            self.assertFalse(deleted)
            blobs["result.json"] = (raw, RESULT_ETAG)
            self.assertEqual(invoke("cleanup"), "cleaned")
            self.assertEqual(invoke("cleanup"), "cleaned")
            self.assertEqual(deleted, ["input.json", "result.json"])
            self.assertEqual(invoke("start"), "previously submitted or closed")
            self.assertEqual((len(uploads), len(dispatches)), (1, 1))

    def test_changed_signed_native_deadline_after_input_upload_prevents_arm_dispatch(self):
        work = self.dest / "transfer"
        work.mkdir()
        pin = self.binding["registration_sha256"]
        lease = {"vm_id": VM, "run_id": RUN, "registration_sha256": pin, "stop_at_utc": STOP_AT,
                 "started_sha256": digest(b"started"), "route_sha256": digest(b"route")}
        shared.immutable(self.dest / "vm.json", shared.encoded(lease))
        sources = {name: name.encode() for name in control.PROGRAMS.values()}
        current = dict(control.bindings(sources, pin), input_sha256=digest(INPUT))
        metadata = properties(dict(current, vm_id=VM))
        with (patch.object(control, "fresh_target", return_value=(VM, VM)),
              patch.object(control, "check_lease", return_value=dict(lease, stop_at_utc="2026-12-05T11:34:00+00:00")),
              patch.object(shared, "fetch", side_effect=[None, None, (INPUT, INPUT_ETAG)]),
              patch.object(shared, "blob", side_effect=[INPUT_ETAG, metadata]) as blob,
              patch.object(shared, "azure") as arm):
            with self.assertRaisesRegex(shared.OperatorError, "changed after private input transfer"):
                control.exchange("start", self.dest.parent, self.dest, work, sources, current, INPUT)
            self.assertEqual([call.args[0] for call in blob.call_args_list], ["upload", "show"])
            self.assertEqual(json.loads((self.dest / "input-version.json").read_bytes())["input_etag"], INPUT_ETAG)
            self.assertFalse((self.dest / "submitted.json").exists())
            arm.assert_not_called()

    def test_valid_outer_digest_cannot_attest_missing_or_repeated_native_calls(self):
        current = self.binding
        for fault in ("batch_count", "missing_case", "duplicate_id", "second_call", "extra_token",
                      "changed_extraction", "changed_ledger", "row_order", "forecast_digest", "wrong_disposition",
                      "wrong_token", "wrong_model", "wrong_token_map", "sealed_before_start", "sealed_at_cutoff",
                      "batch_count_float", "row_call_bool", "row_call_float", "row_token_bool", "row_token_float"):
            with self.subTest(fault=fault), patch.object(control, "INPUT_SHA", digest(INPUT)):
                inner = seal(current)
                if fault == "batch_count":
                    inner["native_calls"] -= 1
                elif fault == "missing_case":
                    inner["rows"].pop()
                elif fault == "duplicate_id":
                    inner["rows"][1]["id"] = inner["rows"][0]["id"]
                elif fault == "second_call":
                    inner["rows"][0]["native_calls"] += 1
                elif fault == "extra_token":
                    inner["rows"][0]["completion_tokens"] += 1
                elif fault == "changed_extraction":
                    inner["rows"][0]["extraction_sha256"] = digest(b"changed extraction")
                elif fault == "changed_ledger":
                    inner["ledger_sha256"] = digest(b"changed ledger")
                elif fault == "row_order":
                    inner["rows"].reverse()
                elif fault == "wrong_disposition":
                    inner["rows"][0]["disposition"] = "not_pay"
                elif fault == "wrong_token":
                    inner["rows"][0]["generated_token_id"] = 1078
                elif fault == "wrong_model":
                    inner["revision"] = "f" * 40
                elif fault == "wrong_token_map":
                    inner["answer_token_ids"] = {"Y": 1078, "N": 1089}
                elif fault == "sealed_before_start":
                    inner["sealed_utc"] = "2026-12-05T11:30:59+00:00"
                elif fault == "sealed_at_cutoff":
                    inner["sealed_utc"] = GUEST_CUTOFF
                elif fault == "batch_count_float":
                    inner["native_calls"] = 24.0
                elif fault in {"row_call_bool", "row_call_float"}:
                    inner["rows"][0]["native_calls"] = True if fault == "row_call_bool" else 1.0
                elif fault in {"row_token_bool", "row_token_float"}:
                    inner["rows"][0]["completion_tokens"] = True if fault == "row_token_bool" else 1.0
                else:
                    inner["rows"][0]["forecast_sha256"] = digest(b"another forecast")
                if fault in {"duplicate_id", "second_call", "extra_token", "changed_extraction",
                             "wrong_disposition", "wrong_token", "row_call_bool", "row_call_float",
                             "row_token_bool", "row_token_float"}:
                    row = inner["rows"][1 if fault == "duplicate_id" else 0]
                    del row["forecast_sha256"]
                    row["forecast_sha256"] = digest(canonical(row))
                raw = shared.encoded(envelope(current, inner))
                with self.assertRaises(shared.OperatorError):
                    control.verify_result((raw, RESULT_ETAG), current, self.dest)
        self.assertFalse((self.dest / "sealed.json").exists())


if __name__ == "__main__":
    unittest.main()
