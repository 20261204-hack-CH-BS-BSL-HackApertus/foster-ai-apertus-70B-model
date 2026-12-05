"""Audit the separate 197-primary/11-repair package on the private host."""

import csv
from datetime import datetime, timezone
from hashlib import sha256
import io
from pathlib import Path
import re

from decision_inputs import canonical, checked_packet, exact_keys, fingerprint, require
from focused200_inputs import (
    COUNT, LEDGER, ORIGINAL, ORIGINAL_CHECKPOINTS, PLAN, RELEASE, ROSTER_SHA, SHARDS,
    SOURCE_APPROVAL_SHA256, SOURCE_COUNT, TEMPLATE, is_sha, read_small,
)


PRIMARY = "foster/competition/f9639778-e4da-4d70-97b2-b3f5643cd606/focused-exploratory-v1"
ZERO = "foster/competition/930957ef-4dad-49cd-a409-be31759cde71/focused-zero-repair-v1"
PHASE = "focused_zero_repair"
COVERAGE = {"test": COUNT, "train": SOURCE_COUNT - COUNT}
AUTHORITY = {"release_sha256": RELEASE, "authorization_sha256": SOURCE_APPROVAL_SHA256, "plan_sha256": PLAN}
ARM = re.compile(r"job-apertus-selfhost-[a-z0-9]{1,48}")
TAG = re.compile(r'"0x[0-9a-fA-F]{1,64}"')
TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?(?:Z|\+00:00)")


def match(actual, expected, error):
    require(type(actual) is dict and expected.keys() <= actual.keys()
            and canonical({k: actual[k] for k in expected}) == canonical(expected), error)


def tick(value):
    parsed = TIME.fullmatch(value) if type(value) is str else None
    require(parsed is not None, "Invalid Azure evidence timestamp")
    seconds = int(datetime.fromisoformat(parsed[1]).replace(tzinfo=timezone.utc).timestamp())
    return seconds * 10_000_000 + int((parsed[2] or "").ljust(7, "0"))


def strong_tag(value):
    require(type(value) is str and TAG.fullmatch(value), "An object requires its quoted strong ETag")
    return value


def writer(arm, status):
    require(exact_keys(arm, {"execution", "started_utc", "finished_utc", "status"})
            and type(arm["execution"]) is str and ARM.fullmatch(arm["execution"])
            and arm["status"] == status, "Wrong recorded Azure writer")
    start = tick(arm["started_utc"])
    if status == "Succeeded":
        require(start < tick(arm["finished_utc"]), "Invalid terminal Azure execution interval")
    return arm


def check_shard(scope, number, policy):
    require(type(number) is int and 0 <= number < SHARDS, "Unknown source shard")
    positions = list(range(number, SOURCE_COUNT, SHARDS))
    match(scope, {"shard": number}, "Changed shard number")
    if number != 12:
        match(scope, {"resolution": "primary_completed", "retained": positions, "missing": [], "repair": None,
                      "status_or_closure_key": f"{PRIMARY}/outputs/status/{number}.json"}, "Changed primary shard")
        return writer(scope["original"], "Succeeded")
    match(scope, {"resolution": "zero_survivors_repaired", "retained": [], "missing": positions,
                  "repair_plan_sha256": policy["zero_proposal_sha256"],
                  "repair_authorization_sha256": policy["zero_authorization_sha256"],
                  "status_or_closure_key": f"{ZERO}/shards/12/status.json"}, "Unauthorized zero-repair partition")
    primary = writer(scope["original"], "Failed")
    repair = writer(scope["repair"], "Succeeded")
    observed = tick(scope["terminal_observed_utc"])
    require(primary["execution"] != repair["execution"] and primary["finished_utc"] is None
            and tick(primary["started_utc"]) < observed < tick(repair["started_utc"]),
            "Original failure and separate repair execution are unverified")
    return repair


def verify_reference(info, arm):
    require(exact_keys(info, {"sha256", "etag", "size", "created_utc", "written_utc"}) and is_sha(info["sha256"])
            and type(info["size"]) is int and 0 < info["size"] <= 4 << 20, "Invalid frozen Azure object")
    strong_tag(info["etag"])
    stamp = tick(info["written_utc"])
    require(tick(arm["started_utc"]) <= tick(info["created_utc"]) == stamp <= tick(arm["finished_utc"]),
            "Source object lies outside its native writer interval")
    return stamp


def verify_frozen_row(row, ordinal, frozen, arm):
    number = ordinal % SHARDS
    recovered = number == 12
    require(row["split"] in ("test", "train") and (not recovered or row["split"] == "test")
            and type(row["id"]) is str and re.fullmatch(r"doc-[0-9a-f]{12}", row["id"])
            and all(is_sha(row[k]) for k in ("pdf_sha256", "source_checkpoint_sha256", "checkpoint_sha256")),
            "Malformed native freeze row")
    suffix = f"{row['split']}/{row['id']}.json"
    raw_key = f"{ZERO}/shards/12/rows/{suffix}" if recovered else f"{PRIMARY}/outputs/rows/{suffix}"
    journal_key = f"{ZERO}/shards/12/journal/{ordinal}.json" if recovered else f"{PRIMARY}/journal/{number}/{ordinal}.json"
    match(row, {"ordinal": ordinal, "shard": number, "attempt": int(recovered), "writer": arm["execution"],
                "writer_status": "Succeeded", "row_key": raw_key, "journal_key": journal_key}, "Wrong checkpoint producer")
    obj = frozen["objects"][raw_key]
    mark = frozen["objects"][journal_key]
    status = frozen["objects"][frozen["shards"][number]["status_or_closure_key"]]
    require(verify_reference(mark, arm) <= verify_reference(obj, arm) <= verify_reference(status, arm)
            and row["checkpoint_sha256"] == obj["sha256"] and row["etag"] == obj["etag"],
            "Changed checkpoint ETag, journal or status")
    return [row["checkpoint_sha256"], strong_tag(row["etag"])]


def check_freeze(frozen, ref, policy, receipt):
    match(frozen, {**AUTHORITY, "version": 1, "phase": PHASE, "purpose": "tournament_exploratory",
                   "formal_confirmation_status": "inconclusive", "registration_sha256": policy["zero_registration_sha256"],
                   "primary_prefix": PRIMARY, "repair_prefix": ZERO, "coverage": COVERAGE}, "Foreign mixed freeze")
    expected = {"version": 1, "phase": PHASE, "key": ZERO + "/merged/frozen.json",
                "sha256": policy["focused_freeze_sha256"], "etag": strong_tag(receipt["freeze_etag"])}
    require(canonical(ref) == canonical(expected), "Unbound cloud freeze reference")
    scopes, rows = frozen["shards"], frozen["rows"]
    require(type(scopes) is list and len(scopes) == SHARDS and type(rows) is list and len(rows) == SOURCE_COUNT
            and canonical(receipt["repair_lineage"]) == canonical(scopes[12]), "Incomplete frozen cohort")
    arms = [check_shard(scope, i, policy) for i, scope in enumerate(scopes)]
    names = [scope["original"]["execution"] for scope in scopes] + [arms[12]["execution"]]
    require(len(set(names)) == SHARDS + 1, "A native execution is reused")
    ordered = [verify_frozen_row(row, i, frozen, arms[i % SHARDS]) for i, row in enumerate(rows)]
    require({key: sum(row["split"] == key for row in rows) for key in COVERAGE} == COVERAGE
            and all(len({row[k] for row in rows}) == SOURCE_COUNT for k in ("id", "source_checkpoint_sha256", "checkpoint_sha256"))
            and not {row["source_checkpoint_sha256"] for row in rows} & {row["checkpoint_sha256"] for row in rows}
            and fingerprint(ordered) == receipt["ordered_checkpoint_etags_sha256"], "Different membership or checkpoint ETags")


def check_case(row, witness, member, original, raw, policy):
    case = checked_packet(raw, witness["case_sha256"])
    match(original, {"id": member["id"], "split": "test", "pdf_sha256": member["pdf_sha256"],
                     "source_checkpoint_sha256": member["source_checkpoint_sha256"], "ordinal": member["ordinal"],
                     "shard": member["shard"]}, "Frozen PDF differs from the organizer")
    match(row, {"id": member["id"], "pdf_sha256": member["pdf_sha256"]}, "CSV row differs from the roster")
    match(witness, {"id": member["id"], "ordinal": member["ordinal"], "split_ordinal": member["split_ordinal"],
                    "blind_row_sha256": fingerprint(row), "logical_input_sha256": fingerprint(
                        {"extraction": row["extraction"], "ledger": row["ledger"]})}, "Wrong ordered test witness")
    expected = {**AUTHORITY, "phase": "focused_candidate", "original_custody_sha256": ORIGINAL, "version": 1,
                "id": original["id"], "split": "test", "pdf_sha256": original["pdf_sha256"], "shard": original["shard"],
                "ordinal": original["ordinal"], "split_ordinal": member["split_ordinal"], "ledger_sha256": LEDGER,
                "extraction_sha256": row["extraction_sha256"], "flags_sha256": row["flags_sha256"],
                "focused_checkpoint_sha256": original["checkpoint_sha256"], "focused_etag": original["etag"],
                "producer_arm": original["writer"], "attempt": original["attempt"], "blind_row_sha256": witness["blind_row_sha256"],
                "logical_input_sha256": witness["logical_input_sha256"], "source_checkpoint_sha256": member["source_checkpoint_sha256"]}
    if original["attempt"]:
        expected.update(recovery_sha256=policy["zero_proposal_sha256"],
                        recovery_authorization_sha256=policy["zero_authorization_sha256"])
    require(set(case) == set(expected) | {"source_evidence_sha256"} and is_sha(case["source_evidence_sha256"]),
            "Unexpected positive case provenance")
    match(case, expected, "Case differs from the frozen checkpoint, writer, inputs or ETag")


def check_csv(raw, rows):
    require(len(rows) == COUNT, "Incorrect CSV cohort")
    reader = csv.reader(io.StringIO(raw.decode("utf-8"), newline=""), strict=True)
    header = ["id", "extraction", "disposition"]
    require(next(reader, None) == header, "Invalid focused CSV header")
    copy = io.StringIO(newline="")
    writer_out = csv.writer(copy, lineterminator="\n")
    writer_out.writerow(header)
    for fields, row in zip(reader, rows, strict=True):
        require(len(fields) == 3 and fields[0] == row["id"] and fields[2] in ("pay", "not_pay")
                and fields[1].encode("utf-8") == canonical(row["extraction"])
                and fingerprint(row["extraction"]) == row["extraction_sha256"], "Focused CSV extraction or order changed")
        writer_out.writerow(fields)
    require(copy.getvalue().encode("utf-8") == raw, "Noncanonical focused submission CSV")


def check_package_audit(audit, frozen, policy):
    match(audit, {"version": 1, "phase": PHASE, "coverage": COVERAGE, "purpose": "tournament_exploratory",
                  "formal_confirmation_status": "inconclusive",
                  "release_sha256": RELEASE, "authorization_sha256": SOURCE_APPROVAL_SHA256,
                  "registration_sha256": policy["zero_registration_sha256"], "freeze_sha256": policy["focused_freeze_sha256"],
                  "organizer_template_sha256": TEMPLATE, "original_checkpoint_set_sha256": ORIGINAL_CHECKPOINTS,
                  "submission_sha256": policy["focused_submission_sha256"], "fresh_200_test_score": None},
          "Physical package audit differs from the authorized CSV or source")
    traces = audit["shard_resolutions"]
    require(type(traces) is list and len(traces) == SHARDS, "Incomplete package writer trace")
    for n, (trace, scope) in enumerate(zip(traces, frozen["shards"], strict=True)):
        fields = ["shard", "original", "repair", "resolution"]
        if n == 12:
            fields.append("terminal_observed_utc")
        match(trace, {k: scope[k] for k in fields}, "Package audit writer trace differs")


def verify_package(merged_dir, policy, receipt, rows, witnesses, roster, load_case):
    """Check the terminal physical package, returning only bounded aggregate evidence."""
    folder = Path(merged_dir)
    require(folder.resolve(strict=True) == folder.absolute() and folder.is_dir(), "Invalid registered package directory")
    def document(filename, field):
        return checked_packet(read_small(folder / filename), policy[field])
    frozen = document("frozen.json", "focused_freeze_sha256")
    reference = document("frozen-cloud.json", "focused_freeze_ref_sha256")
    audit = document("candidate-audit.json", "focused_audit_sha256")
    csv_raw = read_small(folder / "submission.csv")
    csv_sha = sha256(csv_raw).hexdigest()
    require(csv_sha == policy["focused_submission_sha256"], "Different authorized CSV bytes")
    check_freeze(frozen, reference, policy, receipt)
    check_package_audit(audit, frozen, policy)
    require(fingerprint(roster) == ROSTER_SHA and len(roster) == COUNT
            and len(rows) == len(witnesses) == COUNT, "Different organizer roster or projections")
    for position, (row, witness, member) in enumerate(zip(rows, witnesses, roster, strict=True)):
        require(member["split_ordinal"] == position, "Organizer ordering changed")
        original = frozen["rows"][member["ordinal"]]
        check_case(row, witness, member, original, load_case(witness["case_sha256"]), policy)
    check_csv(csv_raw, rows)
    return {"primary_cases": SOURCE_COUNT - len(range(12, SOURCE_COUNT, SHARDS)), "replacement_cases": 11,
            "test_cases": COUNT, "checkpoint_etags_sha256": receipt["ordered_checkpoint_etags_sha256"],
            "submission_sha256": csv_sha}
