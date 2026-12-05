"""Synthetic checks for the focused release, organizer ordering and final input binding."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import focused200_inputs as inputs
from decision_inputs import ADDRESS_FIELDS, COMPARISONS, canonical, fingerprint


def roster_fixture():
    return [{"id": f"doc-{i:012x}", "ordinal": i + 8, "split_ordinal": i, "shard": (i + 8) % 18,
             "pdf_sha256": fingerprint(["fictional-pdf", i]),
             "source_checkpoint_sha256": fingerprint(["fictional-original", i])} for i in range(200)]


def blind_fixture(roster_row):
    extraction = {
        "issuer": {"name": "Synthetic issuer", "uid": None, "address": dict.fromkeys(ADDRESS_FIELDS)},
        "number": str(roster_row["split_ordinal"]), "issued_on": None, "due_on": None,
        "payment": {"iban": None, "reference": None}, "total": 5.25, "subtotal": None, "currency": "CHF",
    }
    ledger = {**dict.fromkeys(COMPARISONS), "blacklist_match": False, "vendor_match_count": 1}
    return {"id": roster_row["id"], "pdf_sha256": roster_row["pdf_sha256"], "extraction": extraction,
            "ledger": ledger, "extraction_sha256": fingerprint(extraction), "flags_sha256": fingerprint(ledger)}


class SourceFixture:
    def __init__(self, roster, shard=None):
        self.objects = {}
        self.rows = []
        scope = "full" if shard is None else "shard"
        frozen = fingerprint("fictional freeze") if shard is None else None
        shards = range(18) if shard is None else [shard]
        evidence = {n: fingerprint(["fictional shard evidence", n]) for n in shards}
        authority = {"release_sha256": inputs.RELEASE, "plan_sha256": inputs.PLAN,
                     "authorization_sha256": inputs.SOURCE_APPROVAL_SHA256}
        witnesses = []
        for original in roster:
            if original["shard"] not in evidence:
                continue
            row = blind_fixture(original)
            logical_sha = fingerprint({"extraction": row["extraction"], "ledger": row["ledger"]})
            witnesses.append({"ordinal": original["ordinal"], "split_ordinal": original["split_ordinal"],
                              "id": row["id"], "blind_row_sha256": fingerprint(row), "logical_input_sha256": logical_sha,
                              "case_sha256": fingerprint(["fictional custody", row["id"]])})
            self.rows.append(row)
        ids = [r["id"] for r in self.rows]
        self.index = {"version": 1, "scope": scope, "split": "test", "count": len(ids), "rows": witnesses,
                      **authority, "organizer_template_sha256": inputs.TEMPLATE, "frozen_sha256": frozen,
                      "cohort_sha256": fingerprint(sorted(ids)), "order_sha256": fingerprint(ids),
                      "pdf_order_sha256": fingerprint([[r["id"], r["pdf_sha256"]] for r in self.rows])}
        self.source_packet = {"schema": 1, "ledger_sha256": inputs.LEDGER,
                              "source_predictions_sha256": frozen or evidence[shard],
                              "source_evidence_sha256": self.put(self.index),
                              "cohort_sha256": self.index["cohort_sha256"], "rows": self.rows}
        count = 208 if shard is None else len(range(shard, 208, 18))
        # Only the test index and packet are accessible. Provenance and control bodies stay out of the worker.
        self.outer = {"version": 1, "phase": "focused_downstream_inputs", "scope": scope, **authority,
                      "ledger_sha256": inputs.LEDGER, "original_manifest_sha256": inputs.MANIFEST,
                      "organizer_template_sha256": inputs.TEMPLATE, "original_custody_sha256": inputs.ORIGINAL,
                      "frozen_sha256": frozen, "implementation_sha256": inputs.EMITTER, "count": count,
                      "shards": [{"shard": n, "evidence_sha256": digest} for n, digest in evidence.items()],
                      "splits": {"test": {"count": len(ids), "manifest_sha256": self.put(self.index),
                                          "packet_sha256": self.put(self.source_packet)},
                                 "train": {"count": count - len(ids), "manifest_sha256": fingerprint("control index"),
                                           "packet_sha256": fingerprint("control packet")}}}
        if shard is None:
            self.outer["focused_submission_sha256"] = fingerprint("fictional submission")

    def put(self, value):
        digest = fingerprint(value)
        self.objects[digest] = canonical(value)
        return digest

    def read(self, digest):
        return self.objects[digest]

    def rebind_index_and_packet(self):
        index_sha = self.put(self.index)
        self.source_packet["source_evidence_sha256"] = index_sha
        self.outer["splits"]["test"].update(manifest_sha256=index_sha, packet_sha256=self.put(self.source_packet))


class Focused200InputTests(unittest.TestCase):
    def setUp(self):
        self.roster = roster_fixture()
        ids = [r["id"] for r in self.roster]
        pins = patch.multiple(inputs, ROSTER_SHA=fingerprint(self.roster), COHORT=fingerprint(sorted(ids)),
                              ORDER=fingerprint(ids), PDF_ORDER=fingerprint([[r["id"], r["pdf_sha256"]]
                                                                          for r in self.roster]))
        pins.start()
        self.addCleanup(pins.stop)

    def test_blind_row_rejects_prior_decision_nested_fields_and_changed_evidence(self):
        row = blind_fixture(self.roster[0])
        self.assertEqual(inputs.validate_row(row), row)
        with self.assertRaises(ValueError):
            inputs.validate_row({**row, "disposition": "untrusted"})
        for field, key in (("extraction", "number"), ("ledger", "blacklist_match")):
            changed = deepcopy(row)
            changed[field][key] = "altered" if field == "extraction" else True
            with self.subTest(field=field), self.assertRaises(ValueError):
                inputs.validate_row(changed)
        row["extraction"]["payment"]["previous_decision"] = "untrusted"
        row["extraction_sha256"] = fingerprint(row["extraction"])
        with self.assertRaises(ValueError):
            inputs.validate_row(row)

    def test_exact_roster_rejects_even_rehashed_invalid_shard_or_duplicate_positions(self):
        self.assertEqual(inputs.validate_roster(canonical(self.roster)), self.roster)
        for field in ("ordinal", "shard", "split_ordinal", "id", "pdf_sha256"):
            changed = deepcopy(self.roster)
            changed[0][field] = changed[1][field]
            with self.subTest(field=field), patch.object(inputs, "ROSTER_SHA", fingerprint(changed)):
                with self.assertRaises(ValueError):
                    inputs.validate_roster(canonical(changed))

    def test_shard_accepts_its_nonconsecutive_template_positions_and_rejects_a_wrong_shard(self):
        source = SourceFixture(self.roster, shard=7)
        raw, digest = canonical(source.outer), fingerprint(source.outer)
        _, index, rows = inputs.verified_split(raw, digest, source.read, self.roster, shard=7)
        self.assertEqual(rows, source.rows)
        positions = [r["split_ordinal"] for r in index["rows"]]
        self.assertEqual(positions, [r["split_ordinal"] for r in self.roster if r["shard"] == 7])
        self.assertGreater(positions[1] - positions[0], 1)
        with self.assertRaises(ValueError):
            inputs.verified_split(raw, digest, source.read, self.roster, shard=8)

    def test_rehashed_manifest_with_a_mismatched_row_ref_or_parent_is_rejected(self):
        for mutation in ("blind_row_sha256", "logical_input_sha256", "case_sha256", "pdf", "plan"):
            source = SourceFixture(self.roster, shard=4)
            if mutation in ("blind_row_sha256", "logical_input_sha256", "case_sha256"):
                source.index["rows"][0][mutation] = source.index["rows"][1][mutation]
            elif mutation == "pdf":
                source.rows[0]["pdf_sha256"] = fingerprint("different PDF")
            else:
                source.index["plan_sha256"] = fingerprint("different plan")
            source.rebind_index_and_packet()
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                inputs.verified_split(canonical(source.outer), fingerprint(source.outer), source.read,
                                      self.roster, shard=4)

    def test_complete_test_only_packet_roundtrips_and_native_rejects_changed_binding_or_bytes(self):
        source = SourceFixture(self.roster)
        packet, binding = inputs.build_final(canonical(source.outer), fingerprint(source.outer), source.read,
                                             canonical(self.roster))
        self.assertEqual(packet, {"schema": 1, "run_id": inputs.RUN_ID, "rows": source.rows})
        self.assertEqual(binding["input_sha256"], fingerprint(packet))
        self.assertEqual(binding["ordered_case_witnesses_sha256"],
                         fingerprint([w["case_sha256"] for w in source.index["rows"]]))
        self.assertEqual(binding["source_frozen_sha256"], source.outer["frozen_sha256"])
        self.assertEqual(binding["focused_submission_sha256"], source.outer["focused_submission_sha256"])
        with TemporaryDirectory() as directory:
            packet_path = Path(directory) / "input.json"
            binding_path = Path(directory) / "binding.json"
            packet_path.write_bytes(canonical(packet))
            binding_path.write_bytes(canonical(binding))
            self.assertEqual(inputs.validated(packet_path, binding_path, fingerprint(binding)), (packet, binding))
            with self.assertRaises(ValueError):
                inputs.validated(packet_path, binding_path, fingerprint("different binding"))
            packet_path.write_bytes(canonical(packet) + b"\n")
            with self.assertRaises(ValueError):
                inputs.validated(packet_path, binding_path, fingerprint(binding))


if __name__ == "__main__":
    unittest.main()
