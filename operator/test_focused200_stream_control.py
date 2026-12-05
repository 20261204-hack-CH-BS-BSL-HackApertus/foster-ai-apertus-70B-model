"""Offline operator checks for versioned, incrementally published competition inputs."""

import copy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import decision_control as base
import focused200_control as full
import focused200_stream_control as stream


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def hashed(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value):
    return hashed(encoded(value))


class Storage:
    """Model conditional private blob operations, including a replacement between checks."""

    def __init__(self):
        self.objects = {}
        self.metadata = {}
        self.uploaded = []
        self.downloaded = []
        self.deleted = []
        self.next_version = 1
        self.race = None

    def put(self, name, data, metadata):
        version = f'"0x{self.next_version:06X}"'
        self.next_version += 1
        self.objects[name] = data, version
        self.metadata[name] = metadata
        return version

    def blob(self, action, name, *args):
        def option(key):
            return args[args.index(key) + 1]

        if action == "exists":
            return name in self.objects
        if action == "upload":
            if option("--if-none-match") != "*" or option("--overwrite") != "false" or name in self.objects:
                raise base.OperatorError("Conditional create failed.")
            fields = []
            for item in args[args.index("--metadata") + 1:]:
                if item.startswith("--"):
                    break
                fields.append(item)
            self.uploaded.append(name)
            return self.put(name, Path(option("--file")).read_bytes(), dict(k.split("=", 1) for k in fields))
        data, version = self.objects[name]
        if action == "show":
            if "metadata" in option("--query"):
                return {"metadata": self.metadata[name], "etag": version}
            return {"size": len(data), "etag": version}
        if (action, name) == self.race:
            self.race = None
            self.put(name, data, self.metadata[name])
        if option("--if-match") != self.objects[name][1]:
            raise base.OperatorError("Blob version changed.")
        if action == "download":
            if (option("--start-range"), option("--end-range")) != ("0", str(len(data) - 1)):
                raise AssertionError("Download was not bounded by the observed length.")
            Path(option("--file")).write_bytes(data)
            self.downloaded.append((name, version))
            return None
        if action == "delete":
            self.deleted.append((name, version))
            del self.objects[name]
            return None
        raise AssertionError(f"Unexpected mocked storage action {action}")


KINDS = ("initial", *(f"chunk{i:04}" for i in range(1, 19)), "final")
VM = "24a21d67-d007-43a9-82b8-658e150ae309"


class StreamControlTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.dest, self.work = self.root / "attempt", self.root / "transfer"
        self.dest.mkdir()
        self.work.mkdir()
        self.storage = Storage()
        mock_blob = patch.object(base, "blob", side_effect=self.storage.blob)
        mock_blob.start()
        self.addCleanup(mock_blob.stop)
        mock_arm = patch.object(base, "azure", side_effect=AssertionError("An offline storage test reached Azure."))
        mock_arm.start()
        self.addCleanup(mock_arm.stop)
        self.data = {k: encoded({"fictional_kind": k, "ordinal": i}) for i, k in enumerate(KINDS)}
        self.current = {"run_id": full.RUN, "vm_id": VM, "dataset_id": "focused200",
                        "registration_sha256": hashed(b"registered fictional study"),
                        "initial_sha256": hashed(self.data["initial"])}

    def publish(self, kind, data=None, expected=None):
        raw = self.data[kind] if data is None else data
        return stream.publish(kind, raw, hashed(raw) if expected is None else expected,
                              self.current, self.dest, self.work)

    def remote_receipt(self, kind):
        raw, etag = self.storage.objects[stream.key(kind)]
        return {"kind": kind, "body_sha256": hashed(raw), "etag": etag}

    def test_registered_names_have_eighteen_separate_slots_and_one_terminal(self):
        expected = [full.PREFIX + "initial.json"]
        expected += [full.PREFIX + f"stream/{i:04}.json" for i in range(1, 19)]
        expected += [full.PREFIX + "stream/final.json"]
        self.assertEqual([stream.key(k) for k in KINDS], expected)
        self.assertEqual(len(set(expected)), 20)

    def test_initial_upload_requires_the_owner_digest_and_replay_preserves_the_first_etag(self):
        kind = "initial"
        with self.assertRaises(base.OperatorError):
            self.publish(kind, expected=hashed(b"wrong owner digest"))
        with self.assertRaises(base.OperatorError):
            self.publish(kind, data=encoded({"unregistered": "alternate initial"}))
        self.assertFalse(self.storage.objects)
        self.publish(kind)
        original = self.remote_receipt(kind)
        self.publish(kind)
        self.assertEqual(self.storage.uploaded, [stream.key(kind)])
        self.assertEqual(self.remote_receipt(kind), original)
        self.assertEqual(self.storage.metadata[stream.key(kind)], {
            "runid": full.RUN, "vmid": VM, "datasetid": "focused200",
            "registrationsha256": self.current["registration_sha256"], "initialsha256": self.current["initial_sha256"],
            "bodysha256": original["body_sha256"], "kind": kind})
        self.assertIn((stream.key(kind), original["etag"]), self.storage.downloaded)

    def test_changed_remote_etag_even_for_identical_bytes_cannot_be_adopted(self):
        self.publish("initial")
        name = stream.key("initial")
        raw, old_etag = self.storage.objects[name]
        replacement = self.storage.put(name, raw, self.storage.metadata[name])
        self.assertNotEqual(old_etag, replacement)
        with self.assertRaises(base.OperatorError):
            stream.observe("initial", self.current, self.dest, self.work)
        with self.assertRaises(base.OperatorError):
            self.publish("initial")
        self.assertEqual(self.storage.objects[name], (raw, replacement))
        self.assertEqual(self.storage.uploaded, [name])

    def test_downloaded_content_and_owner_metadata_are_checked_independently_of_the_etag(self):
        kind = "initial"
        self.publish(kind)
        name = stream.key(kind)
        raw, version = self.storage.objects[name]
        replaced = bytes([raw[0] ^ 1]) + raw[1:]
        self.storage.objects[name] = replaced, version
        with self.assertRaises(base.OperatorError):
            stream.observe(kind, self.current, self.dest, self.work)
        self.storage.objects[name] = raw, version
        self.storage.metadata[name]["registrationsha256"] = hashed(b"different registration")
        with self.assertRaises(base.OperatorError):
            stream.observe(kind, self.current, self.dest, self.work)
        self.assertEqual(self.storage.deleted, [])

    def test_remote_object_without_an_upload_receipt_is_never_adopted(self):
        kind = "initial"
        name = stream.key(kind)
        raw = self.data[kind]
        self.storage.put(name, raw, {"runid": full.RUN, "vmid": VM, "datasetid": "focused200",
                                    "registrationsha256": self.current["registration_sha256"],
                                    "initialsha256": hashed(raw), "bodysha256": hashed(raw), "kind": kind})
        with self.assertRaises(base.OperatorError):
            self.publish(kind)
        self.assertEqual(self.storage.uploaded, [])
        self.assertEqual(self.storage.downloaded, [])

    def fill(self, kinds=KINDS):
        for kind in kinds:
            self.publish(kind)
        return [self.remote_receipt(kind) for kind in kinds]

    def wire(self, records):
        initial, *prefix = records
        return {"initial_sha256": initial["body_sha256"], "initial_etag": initial["etag"],
                "prefix_receipts": prefix}

    def test_all_source_versions_and_order_are_verified_against_local_immutable_receipts(self):
        original = self.fill()
        self.assertEqual(stream.history(self.dest, self.current), original)
        wire = self.wire(original)
        self.assertEqual(stream.verify_receipts(wire, self.dest, self.current), original)
        for fault in ("future_etag", "different_body", "wrong_initial", "swap", "skip", "duplicate", "no_terminal"):
            with self.subTest(fault=fault):
                changed = copy.deepcopy(wire)
                entries = changed["prefix_receipts"]
                if fault == "future_etag":
                    entries[-1]["etag"] = '"0xFFFFFF"'
                elif fault == "different_body":
                    entries[5]["body_sha256"] = hashed(b"other")
                elif fault == "wrong_initial":
                    changed["initial_etag"] = entries[0]["etag"]
                elif fault == "swap":
                    entries[0], entries[1] = entries[1], entries[0]
                elif fault == "skip":
                    entries.pop(5)
                elif fault == "duplicate":
                    entries[6] = dict(entries[5])
                else:
                    entries.pop()
                with self.assertRaises(base.OperatorError):
                    stream.verify_receipts(changed, self.dest, self.current)
        self.assertEqual(stream.history(self.dest, self.current), original)
        self.assertEqual(self.storage.uploaded, [stream.key(kind) for kind in KINDS])

    def test_owner_supplied_terminal_cannot_be_invented_by_the_guest(self):
        partial = self.fill(KINDS[:-1])
        self.assertEqual(stream.history(self.dest, self.current), partial)
        self.assertIsNone(stream.observe("final", self.current, self.dest, self.work))
        fabricated = {"kind": "final", "body_sha256": hashed(self.data["final"]), "etag": '"0xFACADE"'}
        with self.assertRaises(base.OperatorError):
            stream.verify_receipts(self.wire([*partial, fabricated]), self.dest, self.current)
        self.assertNotIn(stream.key("final"), self.storage.objects)

    def test_contiguous_partial_stream_can_be_finalized_only_after_a_real_terminal_publication(self):
        self.publish("initial")
        self.publish("chunk0001")
        with self.assertRaises(base.OperatorError):
            self.publish("chunk0003")
        self.assertNotIn(stream.key("chunk0003"), self.storage.objects)
        self.publish("final")
        self.publish("chunk0001")
        self.publish("final")
        kinds = ("initial", "chunk0001", "final")
        records = [self.remote_receipt(k) for k in kinds]
        self.assertEqual(stream.verify_receipts(self.wire(records), self.dest, self.current), records)
        with self.assertRaises(base.OperatorError):
            self.publish("chunk0002")
        self.assertEqual(self.storage.uploaded, [stream.key(kind) for kind in kinds])

    def test_initial_and_terminal_receipts_can_attest_zero_preceding_shards(self):
        records = self.fill(("initial", "final"))
        self.assertEqual(stream.verify_receipts(self.wire(records), self.dest, self.current), records)
        for field in ("vm_id", "registration_sha256", "initial_sha256"):
            changed = dict(self.current, **{field: hashed(b"different registration")})
            with self.subTest(field=field), self.assertRaises(base.OperatorError):
                stream.verify_receipts(self.wire(records), self.dest, changed)

    def test_oversized_remote_download_and_midread_replacement_are_rejected(self):
        self.publish("initial")
        name = stream.key("initial")
        prior_reads = list(self.storage.downloaded)

        def report_enormous_size(action, key, *args):
            value = self.storage.blob(action, key, *args)
            if action == "show" and "size" in value:
                return dict(value, size=2 ** 50)
            return value

        with (patch.object(base, "blob", side_effect=report_enormous_size),
              self.assertRaises(base.OperatorError)):
            stream.observe("initial", self.current, self.dest, self.work)
        self.storage.race = ("download", name)
        with self.assertRaises(base.OperatorError):
            stream.observe("initial", self.current, self.dest, self.work)
        self.assertEqual(self.storage.downloaded, prior_reads)

    def test_previously_observed_slot_cannot_change_payload_or_be_recreated(self):
        self.fill(KINDS[:2])
        kind = "chunk0001"
        name = stream.key(kind)
        body, original = self.storage.objects[name]
        with self.assertRaises(base.OperatorError):
            self.publish(kind, data=encoded({"different": "same logical slot"}))
        self.assertEqual(self.storage.objects[name], (body, original))
        del self.storage.objects[name]
        self.assertIsNone(stream.observe(kind, self.current, self.dest, self.work))
        with self.assertRaises(base.OperatorError):
            self.publish(kind)
        self.assertEqual(self.storage.uploaded, [stream.key(k) for k in KINDS[:2]])

    def test_all_known_versions_are_checked_before_any_cleanup_delete(self):
        self.fill()
        name = stream.key("final")
        body, _ = self.storage.objects[name]
        self.storage.put(name, body, self.storage.metadata[name])
        with self.assertRaises(base.OperatorError):
            stream.cleanup_versions(self.current, self.dest, self.work)
        self.assertEqual(self.storage.deleted, [])
        self.assertEqual(set(self.storage.objects), {stream.key(k) for k in KINDS})

    def test_cleanup_uses_each_pinned_etag_even_if_a_late_slot_changes_during_deletion(self):
        records = self.fill()
        last = stream.key("final")
        self.storage.race = ("delete", last)
        with self.assertRaises(base.OperatorError):
            stream.cleanup_versions(self.current, self.dest, self.work)
        self.assertIn(last, self.storage.objects)
        self.assertNotEqual(self.storage.objects[last][1], records[-1]["etag"])
        self.assertNotIn(last, [name for name, _ in self.storage.deleted])
        already_deleted = list(self.storage.deleted)
        with self.assertRaises(base.OperatorError):
            stream.cleanup_versions(self.current, self.dest, self.work)
        self.assertEqual(self.storage.deleted, already_deleted)
        self.assertEqual(stream.history(self.dest, self.current), records)

    def test_successful_cleanup_and_retry_remove_only_the_observed_versions(self):
        records = self.fill()
        self.assertCountEqual(stream.cleanup_versions(self.current, self.dest, self.work), KINDS)
        self.assertCountEqual(self.storage.deleted, [(stream.key(r["kind"]), r["etag"]) for r in records])
        self.assertEqual(stream.cleanup_versions(self.current, self.dest, self.work), [])
        self.assertFalse(self.storage.objects)
        self.assertEqual(len(self.storage.deleted), len(KINDS))


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.roster, rows, self.cases = [], [], []
        for i in range(200):
            ordinal = i + i // 25  # Leave gaps for the eight historical controls.
            identifier = f"doc-{((i * 37 + 19) % 200):012x}"
            pdf = fingerprint(["synthetic document", i])
            self.roster.append({"id": identifier, "pdf_sha256": pdf, "split_ordinal": i,
                                "ordinal": ordinal, "shard": ordinal % 18,
                                "source_checkpoint_sha256": fingerprint(["checkpoint", i])})
            extraction = {"issuer": {"name": f"Fictional {i}", "uid": None,
                                     "address": dict.fromkeys(("street", "house_number", "zip", "city", "country"))},
                          "payment": {"iban": None, "reference": None}, "number": str(i),
                          "issued_on": None, "due_on": None, "currency": "CHF", "total": i + 1, "subtotal": None}
            ledger = {"vendor_match_count": 0, "blacklist_match": False, "paid_before_invoice_issue": None,
                      "printed_name_matches_vendor": None, "printed_uid_matches_vendor": None,
                      "printed_iban_matches_vendor": None}
            rows.append({"id": identifier, "pdf_sha256": pdf, "extraction": extraction, "ledger": ledger,
                         "extraction_sha256": fingerprint(extraction), "flags_sha256": fingerprint(ledger)})
            self.cases.append(fingerprint(["case", identifier]))
        self.packet = {"schema": 1, "run_id": full.RUN, "rows": rows}
        self.current = {"run_id": full.RUN, "vm_id": VM, "initial_sha256": fingerprint("initial"),
                        "input_sha256": fingerprint(self.packet), "binding_sha256": fingerprint("final binding"),
                        "stop_at_utc": "2026-12-05T12:00:00.800000+00:00",
                        "guest_cutoff_utc": "2026-12-05T11:59:55+00:00"}
        self.groups = [[i for i, row in enumerate(self.roster) if row["shard"] == shard]
                       for shard in (7, 2, 13, 0, 9, 1, 4, 3, 6, 5, 14, 8, 10, 12, 15, 11, 17, 16)]
        self.pieces = [{"shard": self.roster[group[0]]["shard"], "body_sha256": fingerprint(["piece", sequence]),
                        "rows": [rows[i] for i in group], "cases": [self.cases[i] for i in group]}
                       for sequence, group in enumerate(self.groups, 1)]

    def seal(self, early):
        indices = [(i, n, self.pieces[n - 1]["body_sha256"])
                   for n, group in enumerate(self.groups, 1) for i in group][:early]
        previously_called = {i for i, _, _ in indices}
        indices.extend((i, 0, self.current["binding_sha256"]) for i in range(200) if i not in previously_called)
        schedule = []
        for call, (i, sequence, commitment) in enumerate(indices):
            roster = self.roster[i]
            schedule.append({"ordinal": i, "organizer_ordinal": roster["ordinal"], "call_ordinal": call,
                             "shard": roster["shard"], "release_sequence": sequence, "source_sha256": commitment,
                             "case_sha256": self.cases[i], "row_sha256": fingerprint(self.packet["rows"][i])})
        forecasts = [{k: row[k] for k in ("id", "pdf_sha256", "extraction_sha256", "flags_sha256")}
                     for row in self.packet["rows"]]
        return {"run_id": full.RUN, "input_sha256": self.current["input_sha256"],
                "binding_sha256": self.current["binding_sha256"], "initial_sha256": self.current["initial_sha256"],
                "vm_id_sha256": fingerprint(VM), "expires_utc": self.current["guest_cutoff_utc"],
                "ordered_case_witnesses_sha256": fingerprint(self.cases), "native_calls": 200,
                "execution_schedule": schedule, "execution_schedule_sha256": fingerprint(schedule), "rows": forecasts}

    def verify(self, seal, pieces):
        return stream.verify_schedule(seal, self.current, self.roster, self.packet, self.cases, pieces)

    def test_final_and_partially_consumed_shards_return_all_200_forecasts_in_official_order(self):
        g1, g2 = len(self.groups[0]), len(self.groups[1])
        for published, early in ((0, 0), (2, 0), (2, g1), (3, g1 + g2 // 2), (18, 200)):
            with self.subTest(published=published, actual_early_calls=early):
                seal = self.seal(early)
                self.assertEqual(self.verify(seal, self.pieces[:published]), seal["execution_schedule_sha256"])
                self.assertEqual([r["id"] for r in seal["rows"]], [r["id"] for r in self.roster])
                self.assertEqual(len({r["ordinal"] for r in seal["execution_schedule"]}), 200)
                if early:
                    self.assertNotEqual([r["ordinal"] for r in seal["execution_schedule"]], list(range(200)))

    def test_rehashed_schedule_rejects_per_shard_and_final_reordering_even_with_exactly_200_calls(self):
        early = len(self.groups[0])
        for fault in ("early_swap", "final_swap", "late_early_call", "wrong_shard", "wrong_sequence",
                      "other_early_source", "other_final_source", "wrong_case", "wrong_row_digest",
                      "wrong_ordinal", "duplicate", "missing", "call_number"):
            with self.subTest(fault=fault):
                seal = self.seal(early)
                schedule = seal["execution_schedule"]
                if fault in ("early_swap", "final_swap", "late_early_call"):
                    start, stop = {"early_swap": (0, 1), "final_swap": (early, early + 1),
                                   "late_early_call": (early - 1, early)}[fault]
                    schedule[start], schedule[stop] = schedule[stop], schedule[start]
                    schedule[start]["call_ordinal"], schedule[stop]["call_ordinal"] = start, stop
                elif fault == "duplicate":
                    schedule[-1] = dict(schedule[-2], call_ordinal=199)
                elif fault == "missing":
                    schedule.pop()
                else:
                    index, key, value = {
                        "wrong_shard": (0, "shard", self.pieces[1]["shard"]),
                        "wrong_sequence": (0, "release_sequence", 2),
                        "other_early_source": (0, "source_sha256", self.pieces[1]["body_sha256"]),
                        "other_final_source": (-1, "source_sha256", self.pieces[0]["body_sha256"]),
                        "wrong_case": (0, "case_sha256", self.cases[self.groups[0][1]]),
                        "wrong_row_digest": (0, "row_sha256", schedule[1]["row_sha256"]),
                        "wrong_ordinal": (0, "organizer_ordinal", schedule[1]["organizer_ordinal"]),
                        "call_number": (0, "call_ordinal", 1)}[fault]
                    schedule[index][key] = value
                seal["execution_schedule_sha256"] = fingerprint(schedule)
                with self.assertRaises(base.OperatorError):
                    self.verify(seal, self.pieces[:2])

    def test_even_unused_published_shards_must_match_the_final_rows_and_witnesses(self):
        seal = self.seal(0)
        for fault in ("duplicate_shard", "wrong_shard", "missing_row", "swapped_rows", "changed_witness",
                      "withheld_case", "wrong_row", "duplicate_case"):
            with self.subTest(fault=fault):
                pieces = copy.deepcopy(self.pieces[:3])
                piece = pieces[1]
                if fault == "duplicate_shard":
                    pieces[1] = copy.deepcopy(pieces[0])
                elif fault == "wrong_shard":
                    piece["shard"] = self.pieces[4]["shard"]
                elif fault == "missing_row":
                    piece["rows"].pop()
                elif fault == "swapped_rows":
                    piece["rows"].reverse()
                    piece["cases"].reverse()
                elif fault == "changed_witness":
                    piece["cases"][0] = fingerprint("unregistered case")
                elif fault == "withheld_case":
                    piece["cases"].pop()
                elif fault == "wrong_row":
                    piece["rows"][0]["id"] = piece["rows"][1]["id"]
                else:
                    piece["cases"][0] = piece["cases"][1]
                with self.assertRaises(base.OperatorError):
                    self.verify(seal, pieces)

    def test_schedule_cannot_substitute_forecast_order_vm_expiry_or_final_witness_set(self):
        for fault in ("expiry", "vm", "initial", "binding", "input", "schedule_hash", "case_hash",
                      "missing_forecast", "duplicate_forecast", "sorted_by_id"):
            with self.subTest(fault=fault):
                seal = self.seal(0)
                if fault == "missing_forecast":
                    seal["rows"].pop()
                elif fault == "duplicate_forecast":
                    seal["rows"][-1] = seal["rows"][0]
                elif fault == "sorted_by_id":
                    seal["rows"].sort(key=lambda row: row["id"])
                else:
                    key = {"expiry": "expires_utc", "vm": "vm_id_sha256", "initial": "initial_sha256",
                           "binding": "binding_sha256", "input": "input_sha256", "schedule_hash": "execution_schedule_sha256",
                           "case_hash": "ordered_case_witnesses_sha256"}[fault]
                    seal[key] = self.current["stop_at_utc"] if fault == "expiry" else fingerprint("other run")
                with self.assertRaises(base.OperatorError):
                    self.verify(seal, [])

    def test_recomputed_digest_cannot_register_a_short_or_duplicate_final_case_list(self):
        for fault in ("missing", "duplicate"):
            with self.subTest(fault=fault):
                cases = self.cases.copy()
                seal = self.seal(0)
                if fault == "missing":
                    cases.pop()
                else:
                    cases[199] = cases[198]
                    seal["execution_schedule"][199]["case_sha256"] = cases[199]
                seal["execution_schedule_sha256"] = fingerprint(seal["execution_schedule"])
                seal["ordered_case_witnesses_sha256"] = fingerprint(cases)
                with self.assertRaises(base.OperatorError):
                    stream.verify_schedule(seal, self.current, self.roster, self.packet, cases, [])


if __name__ == "__main__":
    unittest.main()
