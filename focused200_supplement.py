"""Host verification for the separately authorized zero-survivor shard-12 final release."""

from hashlib import sha256
from pathlib import Path
import re

import focused200_inputs as native
import focused200_stream as stream
from decision_inputs import canonical, checked_packet, exact_keys, fingerprint, require
from focused200_supplement_evidence import verify_package


SHARD = 12
LEGACY = tuple(s for s in range(native.SHARDS) if s != SHARD)
INITIAL = "fcbb9e4726f89f2ab2ac6369c44355bc873609c29796c542884ade9b8d8c6626"
PINS = {"implementation_sha256", "legacy_implementation_sha256", "bridge_qa_sha256",
        "zero_merge_source_sha256", "zero_registration_sha256", "zero_proposal_sha256",
        "zero_authorization_sha256", "release_sha256", "authorization_sha256", "plan_sha256"}
TERMINAL = {"focused_freeze_sha256", "focused_freeze_ref_sha256", "focused_audit_sha256",
            "focused_submission_sha256", "shard12_manifest_sha256", "shard12_receipt_sha256"}
POLICY_OWNER = "/root/challenge/worker"
SHARD_OWNER = "/root/challenge/worker/combined_rollout/source_custody"
POLICY_PHASE = "focused_zero_full_publication_policy"
ETAG = re.compile(r'"0x[0-9A-Fa-f]+"')


def equal(actual, expected, message):
    require(canonical(actual) == canonical(expected), message)


def validate_enrollment(raw, expected_sha):
    value = checked_packet(raw, expected_sha)
    fixed = {"schema": 1, "run_id": native.RUN_ID, "source_phase": POLICY_PHASE, "repair_shard": SHARD,
             "retained_repair_shard_rows": 0, "replacement_rows": 11, "release_sha256": native.RELEASE,
             "authorization_sha256": native.SOURCE_APPROVAL_SHA256, "plan_sha256": native.PLAN,
             "legacy_implementation_sha256": native.EMITTER}
    require(exact_keys(value, set(fixed) | PINS), "Unknown supplemental enrollment fields")
    equal({k: value[k] for k in fixed}, fixed, "Unregistered repair scope or model run")
    require(all(native.is_sha(value[k]) for k in PINS) and value["implementation_sha256"] != native.EMITTER,
            "Invalid or misattributed supplemental authority")
    return value


def validate_publication(policy, receipt, outer, enrollment, full_digest, policy_digest, legacy_manifests):
    policy_keys = PINS | TERMINAL | {"version", "phase", "owner", "action", "legacy_shards"}
    require(exact_keys(policy, policy_keys) and fingerprint(policy) == policy_digest
            and fingerprint(outer) == full_digest and all(native.is_sha(policy[k]) for k in TERMINAL),
            "Incorrect supplemental publication policy or frozen source")
    fixed = {"version": 1, "phase": POLICY_PHASE, "owner": POLICY_OWNER, "action": "authorize_zero_full_projection"}
    equal({k: policy[k] for k in fixed}, fixed, "Incorrect source-policy authorization")
    equal({k: policy[k] for k in PINS}, {k: enrollment[k] for k in PINS}, "Unenrolled repair producer or approval")
    require(set(legacy_manifests) == set(LEGACY), "Expected exactly seventeen registered primary shards")
    equal(policy["legacy_shards"], [{"shard": i, "manifest_sha256": legacy_manifests[i]} for i in LEGACY],
          "Original shard lineage differs from the source policy")
    expected = {**policy, "phase": "focused_zero_downstream_full_verified",
                "action": "reconcile_208_rows_to_independent_frozen_package", "policy_sha256": policy_digest,
                "full_manifest_sha256": full_digest, "count": 208, "primary_cases": 197, "replacement_cases": 11,
                "shards": 18, "split_counts": {"test": 200, "train": 8}, "splits": outer["splits"]}
    extra = {"freeze_etag", "repair_lineage", "ordered_checkpoint_etags_sha256", "ordered_case_sha256"}
    require(exact_keys(receipt, set(expected) | extra), "Unexpected final custody record")
    equal({k: receipt[k] for k in expected}, expected, "Unverified final custody record")
    require(type(receipt["freeze_etag"]) is str and ETAG.fullmatch(receipt["freeze_etag"])
            and type(receipt["repair_lineage"]) is dict and type(receipt["repair_lineage"].get("shard")) is int
            and receipt["repair_lineage"]["shard"] == SHARD
            and all(native.is_sha(receipt[k]) for k in ("ordered_checkpoint_etags_sha256", "ordered_case_sha256"))
            and outer["implementation_sha256"] == policy["implementation_sha256"]
            and outer["frozen_sha256"] == policy["focused_freeze_sha256"]
            and outer["focused_submission_sha256"] == policy["focused_submission_sha256"],
            "Unbound merge freeze, package or repair lineage")


def validate_repair_receipt(value, policy, outer):
    lineage = {"zero_report_sha256", "zero_worker_sha256", "zero_inventory_sha256",
               "source_evidence_sha256", "primary_arm_sha256", "replacement_arm_sha256",
               "native_status_sha256", "ordered_checkpoint_etags_sha256"}
    fixed = {k: policy[k] for k in PINS - {"zero_merge_source_sha256"}}
    fixed.update(version=1, phase="focused_zero_downstream_shard_verified", action="publish_verified_zero_survivor_projection",
                 owner=SHARD_OWNER, scope="shard", shard=SHARD, count=11, split_counts={"test": 11, "train": 0},
                 replaced_primary_cases=0, replacement_cases=11, manifest_sha256=fingerprint(outer), splits=outer["splits"])
    require(exact_keys(value, set(fixed) | lineage | {"zero_namespace", "native_status_etag"}),
            "Unexpected shard-12 publication fields")
    equal({k: value[k] for k in fixed}, fixed, "Incorrectly attributed shard-12 producer or count")
    require(all(native.is_sha(value[k]) for k in lineage) and type(value["native_status_etag"]) is str
            and ETAG.fullmatch(value["native_status_etag"]) and type(value["zero_namespace"]) is str
            and bool(value["zero_namespace"]) and value["primary_arm_sha256"] != value["replacement_arm_sha256"]
            and outer["shards"] == [{"shard": SHARD, "evidence_sha256": value["source_evidence_sha256"]}],
            "Invalid repaired ARM, row inventory or strong ETag")


def checked_split(outer, scope, enrolled, roster, load_object):
    full = scope == "full"
    require(scope in {"shard", "full"}, "Unregistered supplemental scope")
    keys = {"version", "phase", "scope", "release_sha256", "authorization_sha256", "plan_sha256", "ledger_sha256",
            "original_manifest_sha256", "organizer_template_sha256", "original_custody_sha256", "frozen_sha256",
            "shards", "splits", "count", "implementation_sha256"}
    require(exact_keys(outer, keys | ({"focused_submission_sha256"} if full else set())), "Unexpected supplemental source")
    native.verify_authority(outer)
    fixed = {"version": 1, "phase": "focused_downstream_inputs", "scope": scope, "count": 208 if full else 11,
             "implementation_sha256": enrolled["implementation_sha256"], "original_custody_sha256": native.ORIGINAL,
             "ledger_sha256": native.LEDGER, "original_manifest_sha256": native.MANIFEST}
    equal({k: outer[k] for k in fixed}, fixed, "Substituted supplemental issuer or cohort")
    shard_numbers = list(range(18)) if full else [SHARD]
    refs = outer["shards"]
    require(type(refs) is list and len(refs) == len(shard_numbers)
            and all(exact_keys(ref, {"shard", "evidence_sha256"}) and type(ref["shard"]) is int
                    and ref["shard"] == s and native.is_sha(ref["evidence_sha256"])
                    for s, ref in zip(shard_numbers, refs, strict=True))
            and len({r["evidence_sha256"] for r in refs}) == len(refs), "Invalid supplemental shard attestations")
    frozen = outer["frozen_sha256"]
    require((native.is_sha(frozen) and native.is_sha(outer["focused_submission_sha256"])) if full else frozen is None,
            "Wrong supplemental freeze scope")
    members = roster if full else [r for r in roster if r["shard"] == SHARD]
    require(exact_keys(outer["splits"], {"test", "train"}), "Unexpected source splits")
    for key, size in (("test", len(members)), ("train", 8 if full else 0)):
        ref = outer["splits"][key]
        require(exact_keys(ref, {"manifest_sha256", "packet_sha256", "count"}) and type(ref["count"]) is int
                and ref["count"] == size and native.is_sha(ref["manifest_sha256"]) and native.is_sha(ref["packet_sha256"]),
                "Invalid supplemental split commitment")
    test = outer["splits"]["test"]
    index = checked_packet(load_object(test["manifest_sha256"]), test["manifest_sha256"])
    packet = checked_packet(load_object(test["packet_sha256"]), test["packet_sha256"])
    facts = {"version": 1, "scope": scope, "split": "test", "count": len(members), "release_sha256": native.RELEASE,
             "authorization_sha256": native.SOURCE_APPROVAL_SHA256, "plan_sha256": native.PLAN,
             "organizer_template_sha256": native.TEMPLATE, "frozen_sha256": frozen, **native.row_order(members)}
    require(exact_keys(index, set(facts) | {"rows"}), "Unexpected supplemental test index")
    equal({k: index[k] for k in facts}, facts, "Mismatched supplemental test membership")
    head = {"schema": 1, "ledger_sha256": native.LEDGER, "cohort_sha256": facts["cohort_sha256"],
            "source_predictions_sha256": frozen if full else refs[0]["evidence_sha256"],
            "source_evidence_sha256": test["manifest_sha256"]}
    require(exact_keys(packet, set(head) | {"rows"}), "Unexpected supplemental test packet")
    equal({k: packet[k] for k in head}, head, "Foreign supplemental test packet")
    rows, witnesses = packet["rows"], index["rows"]
    require(type(rows) is list and type(witnesses) is list and len(rows) == len(witnesses) == len(members),
            "Incomplete supplemental split")
    for member, row, witness in zip(members, rows, witnesses, strict=True):
        native.validate_row(row)
        expected = {k: member[k] for k in ("id", "ordinal", "split_ordinal")}
        expected.update(blind_row_sha256=fingerprint(row), logical_input_sha256=fingerprint(native.logical(row)))
        require(exact_keys(witness, native.WITNESS) and native.is_sha(witness["case_sha256"])
                and row["id"] == member["id"] and row["pdf_sha256"] == member["pdf_sha256"], "Foreign supplemental case")
        equal({k: witness[k] for k in expected}, expected, "Foreign supplemental case witness")
    return rows, witnesses


def reconcile_rows(roster, full_rows, full_witnesses, original_rows, repair_rows):
    require(len(roster) == len(full_rows) == len(full_witnesses) == 200, "Incomplete final test packet")
    originals = {r["split_ordinal"] for r in roster if r["shard"] != SHARD}
    recovered = {r["split_ordinal"] for r in roster if r["shard"] == SHARD}
    require(len(originals) == 189 and len(recovered) == 11 and originals.isdisjoint(recovered)
            and originals | recovered == set(range(200)) and set(original_rows) == originals
            and set(repair_rows) == recovered, "Repair replaces a retained case or omits an organizer case")
    expect = {**original_rows, **repair_rows}
    for i, (member, row, witness) in enumerate(zip(roster, full_rows, full_witnesses, strict=True)):
        require(member["split_ordinal"] == i and member["id"] == row["id"] == witness["id"]
                and member["pdf_sha256"] == row["pdf_sha256"] and witness["split_ordinal"] == i
                and witness["ordinal"] == member["ordinal"], "Final input differs from organizer order")
        equal([row, witness], list(expect[i]), "Final case bytes or immutable witness differ from an accepted source")
    require(len({r["id"] for r in full_rows}) == len({r["case_sha256"] for r in full_witnesses}) == 200,
            "Repeated final test ID or source case")


def originals_from_inbox(inbox, roster):
    previous, records, manifests, evidence = INITIAL, {}, {}, {}
    for sequence in range(1, 18):
        piece = stream.next_piece(inbox, sequence, previous, roster, INITIAL)
        require(piece is not None, "An authentic primary group is missing")
        rows, case_hashes, shard, previous = piece
        require(shard in LEGACY and shard not in manifests, "Duplicate primary or unauthorised shard-12 early group")
        document = checked_packet(native.read_small(inbox / f"{sequence:04}.json"), previous)
        manifests[shard] = document["source_outer_sha256"]
        evidence[shard] = document["outer"]["shards"][0]["evidence_sha256"]
        for row, witness, expected in zip(rows, document["index"]["rows"], case_hashes, strict=True):
            pos = witness["split_ordinal"]
            require(pos not in records and expected == witness["case_sha256"], "Repeated or changed primary test case")
            records[pos] = row, witness
    require(not (inbox / "0018.json").exists() and not (inbox / "0018.json").is_symlink()
            and set(manifests) == set(LEGACY), "Unexpected extra early group or missing primary shard")
    return records, manifests, evidence


def verify_final(export_dir, inbox, *, enrollment_raw, enrollment_sha256, source_receipt_sha256, full_sha256, merged_dir=None):
    """Return a wire-compatible native packet, binding and ordered cases after full host-side verification."""
    export, inbox = Path(export_dir), Path(inbox)
    require(export.name == "export" and export.parent.name == "downstream-inputs", "Unexpected source directory")
    merged = Path(merged_dir) if merged_dir is not None else export.parents[1] / "recovery-contingency/zero/merged"
    enrolled = validate_enrollment(enrollment_raw, enrollment_sha256)
    _, roster = stream.open_initial(inbox / "initial.json", INITIAL)
    primary_rows, primary_manifests, primary_evidence = originals_from_inbox(inbox, roster)
    zero = export / "zero"
    outer = checked_packet(native.read_small(zero / "full/manifest.json"), full_sha256)
    receipt = checked_packet(native.read_small(zero / "full/receipt.json"), source_receipt_sha256)
    policy_sha = receipt["policy_sha256"]
    policy = checked_packet(native.read_small(zero / "full-policy.json"), policy_sha)
    validate_publication(policy, receipt, outer, enrolled, full_sha256, policy_sha, primary_manifests)
    shard = checked_packet(native.read_small(zero / "shards/12.json"), policy["shard12_manifest_sha256"])
    shard_receipt = checked_packet(native.read_small(zero / "shards/12-receipt.json"), policy["shard12_receipt_sha256"])
    validate_repair_receipt(shard_receipt, policy, shard)

    def load_object(key):
        require(native.is_sha(key), "Invalid content-addressed object")
        return native.read_small(export / "objects" / key)

    rows, witnesses = checked_split(outer, "full", enrolled, roster, load_object)
    recovered, repairs = checked_split(shard, "shard", enrolled, roster, load_object)
    expected_evidence = {**primary_evidence, SHARD: shard_receipt["source_evidence_sha256"]}
    equal(outer["shards"], [{"shard": n, "evidence_sha256": expected_evidence[n]} for n in range(18)],
          "Full source differs from an accepted primary or repaired shard")
    repair_rows = {w["split_ordinal"]: (r, w) for r, w in zip(recovered, repairs, strict=True)}
    reconcile_rows(roster, rows, witnesses, primary_rows, repair_rows)
    verify_package(merged, policy, receipt, rows, witnesses, roster, load_object)
    packet = {"schema": 1, "run_id": native.RUN_ID, "rows": rows}
    cases = [w["case_sha256"] for w in witnesses]
    raw = canonical(packet)
    require(len(raw) <= native.MAX_PACKET_BYTES, "Final packet exceeds the registered native limit")
    test = outer["splits"]["test"]
    binding = {**native.fixed_binding(), **native.content_bindings(rows), "source_full_manifest_sha256": full_sha256,
               "source_test_manifest_sha256": test["manifest_sha256"], "source_test_packet_sha256": test["packet_sha256"],
               "source_frozen_sha256": policy["focused_freeze_sha256"], "focused_submission_sha256": policy["focused_submission_sha256"],
               "ordered_case_witnesses_sha256": fingerprint(cases), "input_bytes": len(raw), "input_sha256": sha256(raw).hexdigest()}
    return packet, binding, cases
