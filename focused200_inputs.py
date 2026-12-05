"""Verify the focused competition-test export and bind its ordered native model input."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import tempfile

from decision_batch import PROTOCOL_SHA, messages_for, read_bound
from decision_inputs import (
    LEDGER, MAX_PACKET_BYTES, canonical, checked_packet, exact_keys, fingerprint, require,
    validate_extraction, validate_ledger,
)


RUN_ID = "6e5e80c1-b753-4875-909e-bea168740a35"
SCOPE = "focused_competition_test_200"
COUNT, SHARDS, SOURCE_COUNT = 200, 18, 208
RELEASE = "2d390d728ba099d4ba40208bb42d448f7ca63535ae76562f5ad954ebb2ebccbc"
SOURCE_APPROVAL_SHA256 = "19b0e55384dc83742dec4511af72d297f36732c95e54be792f861203d3fbaebb"
PLAN = "367a3f92600a29815baf8dcad6d01a9b68908b830a0a3dd3fb721e0f0ab09a08"
MANIFEST = "f71337ec2913c6b11e76acf48daf60a7e37c3d1ebde67814a0af63017c0ddf2f"
ORIGINAL = "14afb4b8c2e3b72331e0298bd7c92d76b1d5662914a71c1921ce19672b37c405"
ORIGINAL_CHECKPOINTS = "8ba7b4a6000abd8952e3f4898de1106d7c9bff2dc64629de3e4f08370b573844"
TEMPLATE = "caba05cbbbdbe6f144b81480ea1970fa0ce3b8f83f49daac78b6383c44bbe747"
ROSTER_SHA = "2dfa441b2800d5781d010fe0c9d47fa0cedf9bf94bc353225b4eda3b226e7e22"
ROSTER_RECEIPT = "2bd9918fa44614cf2092850dc9e8435dcc38240846151487606989a788e122a5"
ORDER = "cb1691d21fef914ed596cd5555a05d90a2c947a94f392f31c8117f0bf5f11d73"
COHORT = ORDER
PDF_ORDER = "6ca0ab291fc4bd587dab9b0b2f111acc5480d8f12c865f5b9e5b08bdd9c11866"
EMITTER = "04d327e0f291acbd6bb7bb8b79986d8f38386a49f0713a2c85aba98794f08d45"
HERE = Path(__file__).resolve().parent
DOC = re.compile(r"doc-[0-9a-f]{12}")
SHA = re.compile(r"[0-9a-f]{64}")
WITNESS = {"id", "split_ordinal", "ordinal", "case_sha256", "blind_row_sha256", "logical_input_sha256"}
SOURCE_DIGESTS = {"source_full_manifest_sha256", "source_test_manifest_sha256", "source_test_packet_sha256",
                  "source_frozen_sha256", "focused_submission_sha256", "ordered_case_witnesses_sha256"}


def is_sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def logical(row):
    return {"extraction": row["extraction"], "ledger": row["ledger"]}


def row_order(rows):
    return {"cohort_sha256": fingerprint(sorted(row["id"] for row in rows)),
            "order_sha256": fingerprint([row["id"] for row in rows]),
            "pdf_order_sha256": fingerprint([[row["id"], row["pdf_sha256"]] for row in rows])}


def validate_roster(roster_raw):
    roster = checked_packet(roster_raw, ROSTER_SHA)
    require(type(roster) is list and len(roster) == COUNT, "Invalid organizer roster size")
    for i, r in enumerate(roster):
        require(exact_keys(r, {"id", "ordinal", "shard", "split_ordinal", "source_checkpoint_sha256", "pdf_sha256"})
                and type(r["id"]) is str and DOC.fullmatch(r["id"])
                and type(r["ordinal"]) is int and 0 <= r["ordinal"] < SOURCE_COUNT
                and type(r["split_ordinal"]) is int and r["split_ordinal"] == i
                and type(r["shard"]) is int and r["shard"] == r["ordinal"] % SHARDS
                and is_sha(r["source_checkpoint_sha256"]) and is_sha(r["pdf_sha256"]), "Invalid organizer roster row")
    require(all(len({r[k] for r in roster}) == COUNT for k in ("id", "ordinal", "source_checkpoint_sha256"))
            and row_order(roster) == {"cohort_sha256": COHORT, "order_sha256": ORDER, "pdf_order_sha256": PDF_ORDER},
            "Changed test membership, PDF or organizer order")
    return roster


def validate_row(row):
    require(exact_keys(row, {"id", "pdf_sha256", "extraction_sha256", "flags_sha256", "extraction", "ledger"})
            and type(row["id"]) is str and DOC.fullmatch(row["id"]) and is_sha(row["pdf_sha256"]),
            "Invalid blinded test row")
    validate_extraction(row["extraction"])
    validate_ledger(row["ledger"])
    require(fingerprint(row["extraction"]) == row["extraction_sha256"]
            and fingerprint(row["ledger"]) == row["flags_sha256"], "Changed extraction or issue-date ledger")
    return row


def verify_authority(obj):
    require(type(obj) is dict and obj.get("release_sha256") == RELEASE and obj.get("authorization_sha256") == SOURCE_APPROVAL_SHA256
            and obj.get("plan_sha256") == PLAN and obj.get("organizer_template_sha256") == TEMPLATE,
            "Foreign focused campaign authority")


def verified_split(outer_raw, outer_sha, load_object, roster, *, shard=None):
    """Fetch only the hash-addressed test index and test packet for this authenticated export."""
    require(fingerprint(roster) == ROSTER_SHA, "Unregistered organizer roster")
    outer = checked_packet(outer_raw, outer_sha)
    full = shard is None
    require(full or type(shard) is int and 0 <= shard < SHARDS, "Invalid focused shard")
    scope = "full" if full else "shard"
    manifest_keys = {"version", "phase", "scope", "release_sha256", "authorization_sha256", "plan_sha256",
                     "ledger_sha256", "original_manifest_sha256", "organizer_template_sha256", "original_custody_sha256",
                     "frozen_sha256", "shards", "splits", "count", "implementation_sha256"}
    require(exact_keys(outer, manifest_keys | ({"focused_submission_sha256"} if full else set()))
            and type(outer["version"]) is int and type(outer["count"]) is int
            and exact_keys(outer["splits"], {"test", "train"}), "Unexpected focused export format")
    verify_authority(outer)
    require(outer["version"] == 1 and outer["phase"] == "focused_downstream_inputs" and outer["scope"] == scope
            and outer["implementation_sha256"] == EMITTER and outer["original_custody_sha256"] == ORIGINAL
            and outer["original_manifest_sha256"] == MANIFEST and outer["ledger_sha256"] == LEDGER
            and outer["count"] == (SOURCE_COUNT if full else len(range(shard, SOURCE_COUNT, SHARDS))),
            "Incorrect focused source release")
    refs = outer["shards"]
    expected_shards = list(range(SHARDS)) if full else [shard]
    require(type(refs) is list and len(refs) == len(expected_shards)
            and all(exact_keys(ref, {"shard", "evidence_sha256"}) and type(ref["shard"]) is int
                    and ref["shard"] == n and is_sha(ref["evidence_sha256"])
                    for n, ref in zip(expected_shards, refs, strict=True)), "Invalid source shard attestations")
    require(len({ref["evidence_sha256"] for ref in refs}) == len(refs), "Repeated source shard attestation")
    frozen = outer["frozen_sha256"]
    require((is_sha(frozen) and is_sha(outer.get("focused_submission_sha256"))) if full else frozen is None,
            "Invalid focused freeze")
    test = outer["splits"]["test"]
    members = roster if full else [r for r in roster if r["shard"] == shard]
    require(exact_keys(test, {"count", "manifest_sha256", "packet_sha256"}) and type(test["count"]) is int
            and test["count"] == len(members)
            and is_sha(test["manifest_sha256"]) and is_sha(test["packet_sha256"]), "Invalid test split reference")
    index = checked_packet(load_object(test["manifest_sha256"]), test["manifest_sha256"])
    packet = checked_packet(load_object(test["packet_sha256"]), test["packet_sha256"])
    verify_authority(index)
    require(exact_keys(index, {"version", "scope", "split", "count", "rows", "release_sha256", "authorization_sha256",
                               "plan_sha256", "organizer_template_sha256", "frozen_sha256",
                               "cohort_sha256", "order_sha256", "pdf_order_sha256"})
            and type(index["version"]) is int and index["version"] == 1 and type(index["count"]) is int
            and index["scope"] == scope and index["split"] == "test"
            and index["frozen_sha256"] == frozen and index["count"] == len(members)
            and all(index[key] == value for key, value in row_order(members).items()), "Foreign test index")
    require(exact_keys(packet, {"schema", "rows", "ledger_sha256", "source_predictions_sha256",
                                "source_evidence_sha256", "cohort_sha256"}) and type(packet["schema"]) is int
            and packet["schema"] == 1 and packet["ledger_sha256"] == LEDGER
            and packet["source_evidence_sha256"] == test["manifest_sha256"]
            and packet["source_predictions_sha256"] == (frozen if full else refs[0]["evidence_sha256"])
            and packet["cohort_sha256"] == index["cohort_sha256"], "Foreign test packet")
    rows, witnesses = packet["rows"], index["rows"]
    require(type(rows) is list and type(witnesses) is list and len(rows) == len(witnesses) == len(members),
            "Missing focused test rows")
    for row, witness, member in zip(rows, witnesses, members, strict=True):
        validate_row(row)
        require(exact_keys(witness, WITNESS) and is_sha(witness["case_sha256"])
                and all(type(witness[k]) is int for k in ("ordinal", "split_ordinal"))
                and all(witness[k] == member[k] for k in ("id", "ordinal", "split_ordinal"))
                and row["id"] == member["id"] and row["pdf_sha256"] == member["pdf_sha256"]
                and fingerprint(row) == witness["blind_row_sha256"]
                and fingerprint(logical(row)) == witness["logical_input_sha256"], "Mismatched focused test witness")
    require(len({r["case_sha256"] for r in witnesses}) == len(witnesses), "Repeated focused case witness")
    return outer, index, rows


def content_bindings(rows):
    protocol = read_bound(HERE / "decision_protocol.json", PROTOCOL_SHA)
    return {**row_order(rows),
            "ordered_logical_inputs_sha256": fingerprint([fingerprint(logical(r)) for r in rows]),
            "ordered_prompts_sha256": fingerprint([fingerprint(messages_for(r, protocol)) for r in rows])}


def fixed_binding():
    return {"schema": 1, "run_id": RUN_ID, "scope": SCOPE, "row_count": COUNT, "ledger_sha256": LEDGER,
            "source_release_sha256": RELEASE, "plan_sha256": PLAN, "organizer_manifest_sha256": MANIFEST,
            "organizer_template_sha256": TEMPLATE, "original_checkpoint_set_sha256": ORIGINAL_CHECKPOINTS,
            "inference_protocol_sha256": PROTOCOL_SHA,
            "model_descriptor_sha256": sha256(read_small(HERE / "focused200_protocol.json")).hexdigest()}


def build_final(outer_raw, outer_sha, load_object, roster_raw):
    roster = validate_roster(roster_raw)
    outer, index, rows = verified_split(outer_raw, outer_sha, load_object, roster)
    packet = {"schema": 1, "run_id": RUN_ID, "rows": rows}
    raw = canonical(packet)
    require(len(raw) <= MAX_PACKET_BYTES, "Focused model packet exceeds its registered limit")
    test = outer["splits"]["test"]
    binding = {**fixed_binding(), **content_bindings(rows), "source_full_manifest_sha256": outer_sha,
               "source_test_manifest_sha256": test["manifest_sha256"], "source_test_packet_sha256": test["packet_sha256"],
               "source_frozen_sha256": outer["frozen_sha256"], "focused_submission_sha256": outer["focused_submission_sha256"],
               "ordered_case_witnesses_sha256": fingerprint([r["case_sha256"] for r in index["rows"]]),
               "input_bytes": len(raw), "input_sha256": sha256(raw).hexdigest()}
    return packet, binding


def read_small(path):
    path = Path(path)
    require(path.resolve(strict=True) == path.absolute(), "Unexpected symlink in focused input path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_PACKET_BYTES, "Invalid focused input size")
        raw = source.read(MAX_PACKET_BYTES + 1)
        require(len(raw) == info.st_size, "Focused input changed during read")
    return raw


def validated(packet_path, binding_path, binding_digest):
    binding = checked_packet(read_small(binding_path), binding_digest)
    fixed = fixed_binding()
    aggregates = {"cohort_sha256", "order_sha256", "pdf_order_sha256", "ordered_prompts_sha256",
                  "ordered_logical_inputs_sha256"}
    require(exact_keys(binding, set(fixed) | SOURCE_DIGESTS | aggregates | {"input_bytes", "input_sha256"})
            and all(type(binding[k]) is type(v) and binding[k] == v for k, v in fixed.items())
            and all(is_sha(binding[k]) for k in SOURCE_DIGESTS | aggregates | {"input_sha256"}),
            "Invalid final focused registration")
    raw = read_small(packet_path)
    require(type(binding["input_bytes"]) is int and binding["input_bytes"] == len(raw), "Unexpected model input length")
    packet = checked_packet(raw, binding["input_sha256"])
    require(exact_keys(packet, {"schema", "run_id", "rows"}) and type(packet["schema"]) is int
            and packet["schema"] == 1 and packet["run_id"] == RUN_ID
            and type(packet["rows"]) is list and len(packet["rows"]) == COUNT, "Invalid focused model packet")
    rows = [validate_row(row) for row in packet["rows"]]
    facts = content_bindings(rows)
    require(all(facts[k] == binding[k] for k in aggregates) and facts["cohort_sha256"] == COHORT
            and facts["order_sha256"] == ORDER and facts["pdf_order_sha256"] == PDF_ORDER
            and len({row["id"] for row in rows}) == COUNT, "Changed registered test order, prompt or PDF")
    return packet, binding


def write_once(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent) as temporary:
        temporary.write(raw)
        temporary.flush()
        os.fsync(temporary.fileno())
        try:
            os.link(temporary.name, path)
        except FileExistsError:
            require(read_small(path) == raw, "Existing final input differs from authenticated release")
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-dir", required=True, type=Path)
    parser.add_argument("--full-sha256", required=True)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    export = args.export_dir.resolve(strict=True)
    target = args.out_dir.resolve(strict=True)
    require(target.is_dir() and not (target.stat().st_mode & 0o077), "Expected a private working directory")
    source = read_small(export / "full/manifest.json")
    roster = read_small(export / "roster/test.json")
    packet, binding = build_final(source, args.full_sha256, lambda key: read_small(export / "objects" / key), roster)
    write_once(target / "input.json", canonical(packet))
    write_once(target / "binding.json", canonical(binding))
    print(fingerprint(binding))


if __name__ == "__main__":
    main()
