"""Offline transport checks with generated invoices and conditional in-memory blob storage."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import decision_control as base
import focused200_control as control


RUN = "6e5e80c1-b753-4875-909e-bea168740a35"
VM = "24a21d67-d007-43a9-82b8-658e150ae309"
OTHER_VM = "74474858-745f-4496-91e9-fed292957fb4"
ETAGS = {kind: f'"0x8DE00{number}"' for number, kind in enumerate(("input", "binding", "result"), 1)}
CHANGED = '"0x8DE999"'
STOP = "2026-12-05T12:15:00.725000+00:00"
CUTOFF = "2026-12-05T12:14:55+00:00"
PROTOCOL = {"model": "swiss-ai/Apertus-v1.5-70B", "revision": "b212ebf8758bcd8200cc26b83a3f14759a94aa56",
            "checkpoint_manifest_sha256": base.MANIFEST, "image": base.IMAGE, "tokens": {"Y": "pay", "N": "not_pay"},
            "system": "Review the synthetic record.", "user_prefix": "Synthetic record follows.\n",
            "threads": 24, "max_input_tokens": 4095, "max_new_tokens": 1}


def encoded(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(obj):
    return hashlib.sha256(encoded(obj)).hexdigest()


def prompt_sha(row):
    payload = encoded({"extraction": row["extraction"], "ledger": row["ledger"]}).decode()
    return fingerprint([{"role": "system", "content": PROTOCOL["system"]},
                        {"role": "user", "content": PROTOCOL["user_prefix"] + payload}])


def source_row(index):
    extraction = {"issuer": {"name": f"Fictitious Café {index}", "uid": None,
                             "address": dict.fromkeys(("street", "house_number", "zip", "city", "country"))},
                  "payment": {"iban": None, "reference": None}, "number": f"TRAINING-ONLY-{index}",
                  "issued_on": "2000-01-01", "due_on": None, "currency": "CHF", "total": index + 1, "subtotal": None}
    ledger = {"vendor_match_count": 0, "blacklist_match": False, "paid_before_invoice_issue": None,
              "printed_name_matches_vendor": None, "printed_uid_matches_vendor": None,
              "printed_iban_matches_vendor": None}
    return {"id": f"doc-{index:012x}", "pdf_sha256": fingerprint(["fiction", index]), "extraction": extraction,
            "ledger": ledger, "extraction_sha256": fingerprint(extraction), "flags_sha256": fingerprint(ledger)}


def forecast(row, index):
    letter, token = ("Y", 1089) if index % 2 else ("N", 1078)
    value = {key: row[key] for key in ("id", "pdf_sha256", "extraction_sha256", "flags_sha256")}
    value.update(native_calls=1, completion_tokens=1, prompt_tokens=12, generation_s=1.25,
                 prompt_sha256=prompt_sha(row), input_ids_sha256=fingerprint([1, 33, index]),
                 native_answer=letter, generated_token_id=token, disposition=PROTOCOL["tokens"][letter])
    return dict(value, forecast_sha256=fingerprint(value))


def row_commitments(rows):
    ids = [row["id"] for row in rows]
    logical = [fingerprint({"extraction": r["extraction"], "ledger": r["ledger"]}) for r in rows]
    return {"order_sha256": fingerprint(ids), "cohort_sha256": fingerprint(sorted(ids)),
            "pdf_order_sha256": fingerprint([[r["id"], r["pdf_sha256"]] for r in rows]),
            "ordered_logical_inputs_sha256": fingerprint(logical),
            "ordered_prompts_sha256": fingerprint([prompt_sha(r) for r in rows])}


def study():
    # Deliberately use a registered fixture order that differs from its sorted cohort.
    rows = [source_row((i * 37 + 19) % 200) for i in range(200)]
    packet = {"schema": 1, "run_id": RUN, "rows": rows}
    native = {key: fingerprint(key) for key in control.BINDING_FIELDS}
    native.update(schema=1, run_id=RUN, scope="focused_competition_test_200", row_count=200,
                  input_bytes=len(encoded(packet)), input_sha256=fingerprint(packet),
                  inference_protocol_sha256=control.INFERENCE, **row_commitments(rows))
    outer = {key: fingerprint(key) for key in control.PROGRAMS}
    outer.update(run_id=RUN, dataset_id="focused200", image=base.IMAGE, vm_id=VM,
                 input_sha256=native["input_sha256"], binding_sha256=fingerprint(native),
                 registration_sha256=fingerprint("offline registration"), input_etag=ETAGS["input"],
                 binding_etag=ETAGS["binding"], protocol_sha256=control.INFERENCE,
                 shared_runner_sha256=control.NATIVE, stop_at_utc=STOP)
    inner = dict(native, binding_sha256=outer["binding_sha256"], model=PROTOCOL["model"],
                 revision=PROTOCOL["revision"], image=base.IMAGE, checkpoint_manifest_sha256=base.MANIFEST,
                 profile="cpu-bf16", threads=24, protocol_sha256=control.INFERENCE,
                 runner_sha256=outer["runner_sha256"], native_runner_sha256=control.NATIVE,
                 vm_id_sha256=fingerprint(VM), native_calls=200, answer_token_ids={"Y": 1089, "N": 1078},
                 training=False, started_utc="2026-12-05T12:00:00+00:00",
                 sealed_utc="2026-12-05T12:14:54.999999+00:00", load_s=2.1,
                 rows=[forecast(row, i) for i, row in enumerate(rows)])
    return packet, native, outer, inner


def envelope(outer, inner, **changes):
    raw = encoded(inner)
    value = dict(outer, sealed_base64=base64.b64encode(raw).decode(), sealed_sha256=base.sha(raw),
                 profile="cpu-bf16", threads=24, network="none", manifest_sha256=base.MANIFEST,
                 guest_cutoff_utc=CUTOFF, checkpoint_source="cached", setup_s=1.2, staging_s=3.4, batch_s=456.7)
    value.update(changes)
    return encoded(value)


class BlobStore:
    def __init__(self, case):
        self.case = case
        self.blobs = {}
        self.headers = {}
        self.uploads = []
        self.deletes = []
        self.fail_download = None
        self.fail_upload = None
        self.replace_at_delete = None

    def __call__(self, action, name, *args):
        self.case.assertTrue(name.startswith("selfhost/size70/focused200/" + RUN + "/"))
        kind = name.removeprefix("selfhost/size70/focused200/" + RUN + "/").removesuffix(".json")
        self.case.assertIn(kind, ETAGS)
        opt = lambda key: args[args.index(key) + 1]
        if action == "exists":
            return kind in self.blobs
        if action == "upload":
            self.case.assertEqual((opt("--if-none-match"), opt("--overwrite")), ("*", "false"))
            if self.fail_upload == kind:
                self.fail_upload = None
                raise base.OperatorError("Synthetic storage interruption.")
            if kind in self.blobs:
                raise base.OperatorError("Conditional create failed.")
            self.headers[kind] = dict(pair.split("=", 1) for pair in
                                      args[args.index("--metadata") + 1:args.index("--content-type")])
            self.blobs[kind] = (Path(opt("--file")).read_bytes(), ETAGS[kind])
            self.uploads.append(kind)
            return ETAGS[kind]
        raw, version = self.blobs[kind]
        if action == "show":
            if "metadata" in opt("--query"):
                return {"metadata": self.headers[kind], "etag": version}
            return {"size": len(raw), "etag": version}
        if action == "download":
            self.case.assertEqual((opt("--start-range"), opt("--end-range")), ("0", str(len(raw) - 1)))
            if self.fail_download == kind:
                self.fail_download = None
                raise base.OperatorError("Synthetic readback interruption.")
            if opt("--if-match") != version:
                raise base.OperatorError("Conditional read failed.")
            Path(opt("--file")).write_bytes(raw)
            return None
        if action == "delete":
            if self.replace_at_delete == kind:
                self.replace_at_delete = None
                self.blobs[kind] = (raw, CHANGED)
            if opt("--if-match") != self.blobs[kind][1]:
                raise base.OperatorError("Conditional delete failed.")
            del self.blobs[kind]
            self.deletes.append(kind)
            return None
        self.case.fail(f"Unexpected mocked storage operation {action}")


class FocusedControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.dest = self.root / RUN
        self.work = self.root / "transfer"
        self.work.mkdir()
        self.dest.mkdir()
        self.packet, self.native, self.outer, self.inner = study()
        self.store = BlobStore(self)
        context = ExitStack()
        self.addCleanup(context.close)
        context.enter_context(patch.object(base, "blob", side_effect=self.store))
        self.arm = context.enter_context(patch.object(base, "azure", side_effect=AssertionError("Unexpected Azure call")))

    def verify(self, inner=None, etag=None, **outer_changes):
        raw = envelope(self.outer, self.inner if inner is None else inner, **outer_changes)
        return control.verify_result((raw, etag or ETAGS["result"]), self.outer, self.dest,
                                     self.packet, self.native, PROTOCOL)

    def test_complete_ordered_200_row_input_and_output_exceed_the_old_transport_limit(self):
        self.assertEqual(len({r["id"] for r in self.packet["rows"]}), 200)
        self.assertGreater(len(encoded(self.packet)), 96 * 1024)
        self.assertGreater(len(encoded(self.inner)), 96 * 1024)
        self.assertLess(len(encoded(self.packet)), control.LIMITS["input"])
        self.assertLess(len(envelope(self.outer, self.inner)), control.LIMITS["result"])
        control.check_packet(self.packet, self.native, PROTOCOL, len(encoded(self.packet)))
        receipt = self.verify()
        self.assertEqual((self.dest / "sealed.json").read_bytes(), encoded(self.inner))
        self.assertEqual(receipt["input_etag"], ETAGS["input"])
        self.assertEqual(receipt["binding_etag"], ETAGS["binding"])
        self.assertEqual(receipt["result_etag"], ETAGS["result"])
        self.assertEqual(receipt["guest_cutoff_utc"], CUTOFF)
        self.assertEqual(self.verify(), receipt)
        with self.assertRaises(base.OperatorError):
            self.verify(etag=CHANGED)

    def test_projection_rejects_truncation_duplicated_identity_wrong_order_and_changed_prompt(self):
        for fault in ("missing", "duplicate", "order", "forged_extraction", "prompt",
                      "pdf_order_sha256", "ordered_logical_inputs_sha256"):
            with self.subTest(fault=fault):
                packet, native = copy.deepcopy(self.packet), dict(self.native)
                rows = packet["rows"]
                if fault == "missing":
                    rows.pop()
                elif fault == "duplicate":
                    rows[-1] = dict(rows[0])
                    native.update(row_commitments(rows))
                elif fault == "order":
                    rows.reverse()
                elif fault == "forged_extraction":
                    rows[0]["extraction"]["total"] += 1
                elif fault == "prompt":
                    native["ordered_prompts_sha256"] = fingerprint("unrelated prompts")
                else:
                    native[fault] = row_commitments(rows[::-1])[fault]
                native.update(input_bytes=len(encoded(packet)), input_sha256=fingerprint(packet))
                with self.assertRaises(base.OperatorError):
                    control.check_packet(packet, native, PROTOCOL, native["input_bytes"])

    def test_seal_rejects_incomplete_reordered_or_rehashed_invalid_forecasts(self):
        for fault in ("missing", "duplicate", "order", "calls", "one_as_bool", "token_count",
                      "token_mismatch", "disposition", "prompt", "pdf", "flags", "extraction",
                      "token_digest", "negative_time", "bad_digest"):
            with self.subTest(fault=fault):
                inner = copy.deepcopy(self.inner)
                rows = inner["rows"]
                row = rows[-1]
                if fault == "missing":
                    rows.pop()
                elif fault == "duplicate":
                    rows[-1] = dict(rows[0])
                elif fault == "order":
                    rows[-1], rows[-2] = rows[-2], rows[-1]
                elif fault == "calls":
                    inner["native_calls"] = 200.0
                else:
                    changes = {"one_as_bool": ("native_calls", True), "token_count": ("completion_tokens", 2),
                               "token_mismatch": ("generated_token_id", 1078), "disposition": ("disposition", "not_pay"),
                               "prompt": ("prompt_sha256", rows[-2]["prompt_sha256"]),
                               "pdf": ("pdf_sha256", rows[-2]["pdf_sha256"]),
                               "flags": ("flags_sha256", fingerprint("other ledger")),
                               "extraction": ("extraction_sha256", rows[-2]["extraction_sha256"]),
                               "token_digest": ("input_ids_sha256", "invalid"), "negative_time": ("generation_s", -1),
                               "bad_digest": ("forecast_sha256", fingerprint("unrelated forecast"))}
                    key, value = changes[fault]
                    row[key] = value
                    if fault != "bad_digest":
                        del row["forecast_sha256"]
                        row["forecast_sha256"] = fingerprint(row)
                with self.assertRaises(base.OperatorError):
                    self.verify(inner=inner)
                self.assertFalse((self.dest / "sealed.json").exists())

    def test_seal_binds_native_lineage_vm_generation_deadline_and_source_versions(self):
        for key in (*control.BINDING_FIELDS, "native_runner_sha256", "vm_id_sha256",
                    "runner_sha256", "revision", "binding_sha256"):
            with self.subTest(native_binding=key):
                inner = dict(self.inner, **{key: fingerprint("wrong value")})
                with self.assertRaises(base.OperatorError):
                    self.verify(inner=inner)
        for changes in ({"guest_cutoff_utc": STOP}, {"vm_id": OTHER_VM},
                        {"input_etag": CHANGED}, {"binding_etag": CHANGED}, {"network": "bridge"}):
            with self.subTest(envelope_field=next(iter(changes))), self.assertRaises(base.OperatorError):
                self.verify(**changes)
        for start, end in ((CUTOFF, CUTOFF), (CUTOFF, self.inner["sealed_utc"])):
            with self.subTest(clocks=(start, end)), self.assertRaises(base.OperatorError):
                self.verify(inner=dict(self.inner, started_utc=start, sealed_utc=end))
        self.assertFalse((self.dest / "sealed.json").exists())

    def observe(self, kind, *, upload=True):
        raw = encoded(self.packet if kind == "input" else self.native)
        return control.ensure_object(kind, raw, self.outer, self.dest, self.work, upload=upload)

    def test_failed_second_upload_resumes_only_the_uncreated_binding(self):
        self.store.fail_upload = "binding"
        self.assertEqual(self.observe("input"), ETAGS["input"])
        with self.assertRaises(base.OperatorError):
            self.observe("binding")
        self.assertTrue((self.dest / "input-version.json").exists())
        self.assertFalse((self.dest / "binding-version.json").exists())
        self.assertEqual(self.observe("input"), ETAGS["input"])
        self.assertEqual(self.observe("binding"), ETAGS["binding"])
        self.assertEqual(self.store.uploads, ["input", "binding"])
        self.arm.assert_not_called()

    def test_second_upload_etag_is_pinned_before_a_failed_readback_and_never_recreated(self):
        self.observe("input")
        self.store.fail_download = "binding"
        with self.assertRaises(base.OperatorError):
            self.observe("binding")
        self.assertEqual(json.loads((self.dest / "binding-version.json").read_bytes())["etag"], ETAGS["binding"])
        self.assertEqual(self.observe("input"), ETAGS["input"])
        self.assertEqual(self.observe("binding"), ETAGS["binding"])
        self.assertEqual(self.store.uploads, ["input", "binding"])
        raw, _ = self.store.blobs["binding"]
        self.store.blobs["binding"] = raw, CHANGED
        with self.assertRaises(base.OperatorError):
            self.observe("binding")
        del self.store.blobs["binding"]
        with self.assertRaises(base.OperatorError):
            self.observe("binding")
        self.assertEqual(self.store.uploads, ["input", "binding"])

    def test_existing_unreceipted_object_and_etag_race_are_never_adopted(self):
        raw = encoded(self.packet)
        self.store.blobs["input"] = (raw, ETAGS["input"])
        self.store.headers["input"] = control.metadata("input", self.outer)
        with self.assertRaises(base.OperatorError):
            self.observe("input")
        del self.store.blobs["input"]
        self.observe("input")
        self.store.blobs["input"] = (raw, CHANGED)
        # Simulate replacement strictly between conditional byte read and metadata recheck.
        with patch.object(control, "fetch", return_value=(raw, ETAGS["input"])), self.assertRaises(base.OperatorError):
            self.observe("input")
        self.assertEqual(json.loads((self.dest / "input-version.json").read_bytes())["etag"], ETAGS["input"])
        self.arm.assert_not_called()

    def test_large_private_objects_use_matching_conditional_bounded_downloads(self):
        for kind, raw in (("input", encoded(self.packet)), ("result", envelope(self.outer, self.inner))):
            with self.subTest(kind=kind):
                name = control.PREFIX + kind + ".json"
                self.store.blobs[kind] = (raw, ETAGS[kind])
                self.assertGreater(len(raw), 96 * 1024)
                self.assertEqual(control.fetch(name, self.work, control.LIMITS[kind]), (raw, ETAGS[kind]))
                with self.assertRaises(base.OperatorError):
                    control.fetch(name, self.work, len(raw) - 1)

    @contextmanager
    def campaign(self, *, ready=None, entered=None, simultaneous=None):
        scratch = self.root / "tmp" / control.TAG
        input_path = scratch / "inputs/input.json"
        input_path.parent.mkdir(parents=True)
        files = {"input": encoded(self.packet), "binding": encoded(self.native)}
        input_path.write_bytes(files["input"])
        (input_path.parent / "binding.json").write_bytes(files["binding"])
        software = {name: ("mock source " + name).encode() for name in control.PROGRAMS.values()}
        software.update({Path(name).name: b"mock guest" for name in control.DEPLOYED})
        software["prepare-disk.sh"] = b"exit 0"
        binding = {key: value for key, value in self.outer.items()
                   if key not in {"vm_id", "input_etag", "binding_etag", "stop_at_utc"}}
        pin = binding["registration_sha256"]
        lease = dict(run_id=RUN, vm_id=VM, registration_sha256=pin, stop_at_utc=STOP,
                     started_sha256=fingerprint("begun"), route_sha256=fingerprint("routed"))
        self.dest = scratch / RUN

        def fresh(_scratch, registered_pin, dest):
            self.assertEqual((_scratch, registered_pin, dest), (scratch, pin, self.dest))
            base.immutable(dest / "vm.json", base.encoded(lease))
            return VM, VM

        def registered(root, path, digest):
            self.assertEqual((root, path, digest), (self.root, scratch, pin))
            if simultaneous is not None and entered.is_set():
                simultaneous.set()
            return files, software, binding, self.packet, self.native, PROTOCOL

        def arm(*args):
            self.assertEqual(args[:3], ("vm", "run-command", "invoke"))
            script = Path(args[args.index("--scripts") + 1].removeprefix("@")).read_text()
            self.assertIn("foster-apertus70-focused200", script)
            self.assertIn("flock", script)
            self.assertIn("RuntimeMaxSec=60min", script)
            self.assertIn(STOP, script)
            for key in ("input_sha256", "binding_sha256", "registration_sha256"):
                self.assertIn(self.outer[key], script)
            self.assertNotIn(self.packet["rows"][0]["id"], script)
            self.assertNotIn(base64.b64encode(files["input"]).decode(), script)
            self.assertEqual(set(self.store.blobs), {"input", "binding"})
            if entered is not None:
                entered.set()
                self.assertTrue(simultaneous.wait(timeout=5), "The second start never reached registration.")
            return ["FOCUSED200_DISPATCHED"]

        self.arm.side_effect = arm
        with (patch.object(Path, "cwd", return_value=self.root),
              patch.object(control, "HERE", self.root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator"),
              patch.object(control, "registered", side_effect=registered), patch.object(base, "private_storage"),
              patch.object(control, "fresh_target", side_effect=fresh),
              patch.object(control, "check_lease", return_value=lease if ready is None else dict(lease, **ready))):
            yield lambda action: control.operate(action, scratch, RUN, input_path, pin)

    def test_two_simultaneous_starts_after_partial_transfer_dispatch_once_and_cleanup_uses_first_etags(self):
        first_in_arm, second_registered = threading.Event(), threading.Event()
        with self.campaign(entered=first_in_arm, simultaneous=second_registered) as command:
            self.store.fail_download = "binding"
            with self.assertRaises(base.OperatorError):
                command("start")
            self.arm.assert_not_called()
            self.assertEqual(self.store.uploads, ["input", "binding"])
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(command, "start")
                self.assertTrue(first_in_arm.wait(timeout=5))
                retry = pool.submit(command, "start")
                self.assertEqual(first.result(timeout=10), "submitted")
                self.assertEqual(retry.result(timeout=10), "previously submitted or closed")
            self.assertEqual(self.store.uploads, ["input", "binding"])
            self.assertEqual(self.arm.call_count, 1)
            raw = envelope(self.outer, self.inner)
            self.store.blobs["result"] = (raw, ETAGS["result"])
            self.assertEqual(command("collect"), "collected")
            for kind in ("binding", "input", "result"):
                with self.subTest(changed_original=kind):
                    stored = self.store.blobs[kind]
                    self.store.blobs[kind] = (stored[0], CHANGED)
                    with self.assertRaises(base.OperatorError):
                        command("cleanup")
                    self.assertEqual(self.store.deletes, [])
                    self.store.blobs[kind] = stored
            self.assertEqual(command("cleanup"), "cleaned")
            self.assertEqual(command("cleanup"), "cleaned")
            self.assertEqual(self.store.deletes, ["input", "binding", "result"])
            self.assertEqual(command("start"), "previously submitted or closed")
            self.assertEqual(self.arm.call_count, 1)

    def test_deletion_race_preserves_replacement_and_prevents_closed_marker(self):
        with self.campaign() as command:
            self.assertEqual(command("start"), "submitted")
            self.store.blobs["result"] = (envelope(self.outer, self.inner), ETAGS["result"])
            self.assertEqual(command("collect"), "collected")
            self.store.replace_at_delete = "binding"
            with self.assertRaises(base.OperatorError):
                command("cleanup")
            self.assertEqual(self.store.deletes, ["input"])
            self.assertEqual(self.store.blobs["binding"][1], CHANGED)
            self.assertFalse((self.dest / "closed.json").exists())
            with self.assertRaises(base.OperatorError):
                command("cleanup")
            self.assertEqual(self.store.deletes, ["input"])
            self.assertEqual(self.store.blobs["result"][1], ETAGS["result"])

    def test_generation_or_deadline_drift_after_both_uploads_prevents_arm(self):
        # Both real conditional writes complete before the controller revalidates generation.
        for key, value in (("vm_id", OTHER_VM), ("stop_at_utc", CUTOFF)):
            with self.subTest(changed=key), tempfile.TemporaryDirectory(dir=self.root) as temporary:
                original_root = self.root
                self.root = Path(temporary)
                try:
                    self.store.blobs.clear()
                    self.store.uploads.clear()
                    with self.campaign(ready={key: value}) as command, self.assertRaises(base.OperatorError):
                        command("start")
                    self.assertEqual(self.store.uploads, ["input", "binding"])
                    self.assertTrue((self.dest / "input-version.json").exists())
                    self.assertTrue((self.dest / "binding-version.json").exists())
                    self.assertFalse((self.dest / "submitted.json").exists())
                    self.arm.assert_not_called()
                finally:
                    self.root = original_root

    def test_lease_validates_the_full_generation_route_and_one_hour_deadline(self):
        infra = self.root / "infra"
        (infra / "work").mkdir(parents=True)
        route_source = b"synthetic route verifier"
        (infra / "route_check.py").write_bytes(route_source)
        now = datetime.now(timezone.utc)
        at = lambda seconds: (now + timedelta(seconds=seconds)).isoformat()
        pin = self.outer["registration_sha256"]

        def save(name, value):
            data = base.encoded(value)
            (infra / name).write_bytes(data)
            return base.sha(data)

        for fault in (None, "wrong_vm", "extended", "drift", "public_route", "stale"):
            with self.subTest(fault=fault):
                common = {"run_id": control.TAG, "batch_uuid": RUN}
                start = dict(common, registration_sha256=pin, started_at_utc=at(-30),
                             stop_at_utc=at(3600 if fault == "extended" else 120), service_tag_cache_sha256="a" * 64)
                route = dict(common, registration_sha256=pin, started_sha256=save("started.json", start), vm_id=VM,
                             started_at_utc=start["started_at_utc"], verified_at_utc=at(-20),
                             service_tag_cache_sha256="a" * 64, operator_sha256=base.sha(route_source),
                             storage_primary_region="swedencentral", region="swedencentral",
                             vm_size="Standard_E48ds_v6", storage_hostname=control.historical.ACCOUNT_HOST,
                             endpoint_state="Succeeded", service_endpoint="Microsoft.Storage", direct_public_ip=None,
                             network_route_table_attached=False, matching_routes=[
                                 {"next_hop": "Internet" if fault == "public_route" else "VirtualNetworkServiceEndpoint"}])
                save("ready.json", dict(common, at_utc=at(-10), vm_id=VM,
                                        route_receipt_sha256=save("route-verified.json", route),
                                        stop_at_utc=at(150) if fault == "drift" else start["stop_at_utc"]))
                save("work/supervisor.json", dict(batch_uuid=RUN, pid=1000, monotonic=50 if fault == "stale" else 99))
                with (patch.object(control.time, "monotonic", return_value=100),
                      patch.object(control.os, "kill") as probe):
                    if fault:
                        with self.assertRaises(base.OperatorError):
                            control.check_lease(self.root, pin, OTHER_VM if fault == "wrong_vm" else VM)
                        probe.assert_not_called()
                    else:
                        lease = control.check_lease(self.root, pin, VM)
                        self.assertEqual((lease["vm_id"], lease["stop_at_utc"]), (VM, start["stop_at_utc"]))
                        probe.assert_called_once_with(1000, 0)


if __name__ == "__main__":
    unittest.main()
