"""Synthetic coverage for the supplemental host's frozen writer and CSV checks."""

from copy import deepcopy
import csv
from hashlib import sha256
import io
import json
import unittest

from focused200_supplement_evidence import check_csv, check_shard


PRIMARY = "foster/competition/f9639778-e4da-4d70-97b2-b3f5643cd606/focused-exploratory-v1"
ZERO = "foster/competition/930957ef-4dad-49cd-a409-be31759cde71/focused-zero-repair-v1"
POLICY = {k: sha256(k.encode()).hexdigest() for k in ("zero_proposal_sha256", "zero_authorization_sha256")}


def shard_scope(number):
    recovered = number == 12
    indices = list(range(number, 208, 18))
    original = {"execution": f"job-apertus-selfhost-s{number}", "status": "Failed" if recovered else "Succeeded",
                "started_utc": "2026-12-05T03:00:00Z", "finished_utc": None if recovered else "2026-12-05T03:01:00Z"}
    if not recovered:
        return {"shard": number, "original": original, "repair": None, "resolution": "primary_completed",
                "retained": indices, "missing": [], "status_or_closure_key": f"{PRIMARY}/outputs/status/{number}.json"}
    repair = {"execution": "job-apertus-selfhost-z12", "status": "Succeeded",
              "started_utc": "2026-12-05T03:04:00Z", "finished_utc": "2026-12-05T03:08:00Z"}
    return {"shard": number, "original": original, "repair": repair, "resolution": "zero_survivors_repaired",
            "retained": [], "missing": indices, "status_or_closure_key": f"{ZERO}/shards/{number}/status.json",
            "terminal_observed_utc": "2026-12-05T03:02:00Z", "repair_plan_sha256": POLICY["zero_proposal_sha256"],
            "repair_authorization_sha256": POLICY["zero_authorization_sha256"]}


class ShardEvidenceTests(unittest.TestCase):
    def test_each_partition_selects_the_recorded_successful_writer(self):
        for number in range(18):
            with self.subTest(number=number):
                scope = shard_scope(number)
                self.assertEqual(check_shard(scope, number, POLICY), scope["repair" if number == 12 else "original"])

    def test_unrelated_primary_cannot_drop_a_row_or_reassign_it_to_repair(self):
        scope = shard_scope(7)
        scope["missing"].append(scope["retained"].pop())
        with self.assertRaises(ValueError):
            check_shard(scope, 7, POLICY)

    def test_repair_cannot_claim_a_prior_survivor(self):
        scope = shard_scope(12)
        scope["retained"].append(scope["missing"].pop(0))
        with self.assertRaises(ValueError):
            check_shard(scope, 12, POLICY)

    def test_repair_requires_separate_writer_succeeded_and_authorized(self):
        scope = shard_scope(12)
        bad_scopes = [
            {**scope, "repair": {**scope["repair"], "execution": scope["original"]["execution"]}},
            {**scope, "repair": {**scope["repair"], "status": "Running"}},
            {**scope, "repair_authorization_sha256": sha256(b"other authority").hexdigest()},
        ]
        for altered in bad_scopes:
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                check_shard(altered, 12, POLICY)


def serialized(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def csv_rows():
    result = []
    for i in range(200):
        extraction = {"number": str(i), "issuer": {"name": 'Société, "synthetic"'}}
        result.append({"id": f"doc-{i:012x}", "extraction": extraction,
                       "extraction_sha256": sha256(serialized(extraction).encode()).hexdigest()})
    return result


def csv_bytes(rows):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(("id", "extraction", "disposition"))
    for i, row in enumerate(rows):
        writer.writerow((row["id"], serialized(row["extraction"]), "pay" if i % 2 else "not_pay"))
    return stream.getvalue().encode("utf-8")


class CsvEvidenceTests(unittest.TestCase):
    def test_all_printed_utf8_extractions_in_organizer_order(self):
        rows = csv_rows()
        check_csv(csv_bytes(rows), rows)

    def test_forged_extraction_and_reordered_or_extra_row_fail(self):
        rows = csv_rows()
        forged = deepcopy(rows)
        forged[147]["extraction"]["number"] = "foreign"
        for name, altered in (("field", forged), ("order", [rows[1], rows[0], *rows[2:]]),
                              ("extra", [*rows, rows[0]]), ("short", rows[:-1])):
            with self.subTest(variant=name), self.assertRaises(ValueError):
                check_csv(csv_bytes(altered), rows)

    def test_csv_representation_and_dispositions_are_bound(self):
        rows = csv_rows()
        raw = csv_bytes(rows)
        for name, altered in (("invalid_disposition", raw.replace(b",not_pay\n", b",unknown\n", 1)),
                              ("extra_header", raw.split(b"\n", 1)[0] + b"\n" + raw),
                              ("different_newlines", raw.replace(b"\n", b"\r\n"))):
            with self.subTest(variant=name), self.assertRaises(ValueError):
                check_csv(altered, rows)
