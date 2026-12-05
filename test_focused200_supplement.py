"""Synthetic checks for the enrolled eleven-invoice shard 12 supplement."""

from copy import deepcopy
import unittest
from unittest.mock import patch

import focused200_inputs as inputs
import focused200_supplement as supply
from decision_inputs import canonical, fingerprint
from test_focused200_inputs import SourceFixture, roster_fixture


def enrollment_fixture():
    return {
        "schema": 1, "run_id": inputs.RUN_ID, "source_phase": "focused_zero_full_publication_policy",
        "repair_shard": 12, "retained_repair_shard_rows": 0, "replacement_rows": 11,
        "implementation_sha256": fingerprint("fictional supplement emitter"),
        "legacy_implementation_sha256": inputs.EMITTER, "bridge_qa_sha256": fingerprint("fictional QA"),
        "zero_merge_source_sha256": fingerprint("fictional merge"), "zero_registration_sha256": fingerprint("registration"),
        "zero_proposal_sha256": fingerprint("proposal"), "zero_authorization_sha256": fingerprint("authorization"),
        "release_sha256": inputs.RELEASE, "authorization_sha256": inputs.SOURCE_APPROVAL_SHA256,
        "plan_sha256": inputs.PLAN,
    }


def publication_fixture(outer):
    enrollment = enrollment_fixture()
    outer["implementation_sha256"] = enrollment["implementation_sha256"]
    legacy = {i: fingerprint(["fictional primary manifest", i]) for i in range(18) if i != 12}
    policy = {k: v for k, v in enrollment.items() if k.endswith("_sha256")}
    policy.update(version=1, phase="focused_zero_full_publication_policy", owner="/root/challenge/worker",
                  action="authorize_zero_full_projection", focused_freeze_sha256=outer["frozen_sha256"],
                  focused_freeze_ref_sha256=fingerprint("freeze ref"), focused_audit_sha256=fingerprint("audit"),
                  focused_submission_sha256=outer["focused_submission_sha256"],
                  shard12_manifest_sha256=fingerprint("shard 12 manifest"),
                  shard12_receipt_sha256=fingerprint("shard 12 receipt"),
                  legacy_shards=[{"shard": i, "manifest_sha256": value} for i, value in legacy.items()])
    receipt = {**deepcopy(policy), "phase": "focused_zero_downstream_full_verified",
               "action": "reconcile_208_rows_to_independent_frozen_package", "policy_sha256": fingerprint(policy),
               "full_manifest_sha256": fingerprint(outer), "freeze_etag": '"0xA4"', "count": 208,
               "primary_cases": 197, "replacement_cases": 11, "shards": 18,
               "split_counts": {"test": 200, "train": 8}, "splits": deepcopy(outer["splits"]),
               "repair_lineage": {"shard": 12}, "ordered_checkpoint_etags_sha256": fingerprint("versions"),
               "ordered_case_sha256": fingerprint("case order")}
    return enrollment, legacy, policy, receipt


class Focused200SupplementTests(unittest.TestCase):
    def setUp(self):
        self.roster = roster_fixture()
        identifiers = [r["id"] for r in self.roster]
        pins = patch.multiple(inputs, ROSTER_SHA=fingerprint(self.roster), COHORT=fingerprint(sorted(identifiers)),
                              ORDER=fingerprint(identifiers),
                              PDF_ORDER=fingerprint([[r["id"], r["pdf_sha256"]] for r in self.roster]))
        pins.start()
        self.addCleanup(pins.stop)
        self.source = SourceFixture(self.roster)
        self.rows, self.witnesses = self.source.rows, self.source.index["rows"]
        self.original, self.repair = {}, {}
        for i, member in enumerate(self.roster):
            target = self.repair if member["shard"] == 12 else self.original
            target[i] = (deepcopy(self.rows[i]), deepcopy(self.witnesses[i]))

    def reconcile(self, original=None, repair=None):
        return supply.reconcile_rows(self.roster, self.rows, self.witnesses,
                                     self.original if original is None else original,
                                     self.repair if repair is None else repair)

    def test_exact_17_original_shards_and_11_repair_rows_reconcile_in_template_order(self):
        self.assertEqual({self.roster[i]["shard"] for i in self.original}, set(range(18)) - {12})
        self.assertEqual((len(self.original), len(self.repair), len(self.rows)), (189, 11, 200))
        self.reconcile()

    def test_shard_12_cannot_be_admitted_by_the_original_17_group_reader(self):
        piece = [self.rows[0]], [self.witnesses[0]["case_sha256"]], 12, fingerprint("group")
        with patch.object(supply.stream, "next_piece", return_value=piece) as get_piece:
            with self.assertRaisesRegex(ValueError, "shard-12 early group"):
                supply.originals_from_inbox(None, self.roster)
        get_piece.assert_called_once_with(None, 1, supply.INITIAL, self.roster, supply.INITIAL)

    def test_full_and_repair_splits_require_registered_rows_and_exact_witnesses(self):
        enrollment = enrollment_fixture()
        for shard, scope in ((None, "full"), (12, "shard")):
            source = SourceFixture(self.roster, shard=shard)
            source.outer["implementation_sha256"] = enrollment["implementation_sha256"]
            rows, witnesses = supply.checked_split(source.outer, scope, enrollment, self.roster, source.read)
            expected = [r for r in self.roster if shard is None or r["shard"] == shard]
            self.assertEqual([r["id"] for r in rows], [r["id"] for r in expected])
            self.assertEqual(witnesses, source.index["rows"])
            source.index["rows"][0]["logical_input_sha256"] = fingerprint("different logical input")
            source.rebind_index_and_packet()
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                supply.checked_split(source.outer, scope, enrollment, self.roster, source.read)

    def test_positions_cannot_be_removed_shared_or_reassigned_between_the_two_sources(self):
        old_pos, new_pos = min(self.original), min(self.repair)
        missing = dict(self.repair)
        del missing[new_pos]
        with self.assertRaises(ValueError):
            self.reconcile(repair=missing)
        with self.assertRaises(ValueError):
            self.reconcile(original={**self.original, new_pos: self.repair[new_pos]})
        original, repair = dict(self.original), dict(self.repair)
        original[new_pos], repair[old_pos] = repair.pop(new_pos), original.pop(old_pos)
        with self.assertRaises(ValueError):
            self.reconcile(original=original, repair=repair)

    def test_self_consistent_issuer_or_witness_replacement_cannot_change_either_source(self):
        for pool in (self.original, self.repair):
            pos = min(pool)
            for mutation in ("issuer", "case"):
                candidate = deepcopy(pool)
                row, witness = candidate[pos]
                if mutation == "issuer":
                    row["extraction"]["issuer"]["name"] = "Different fictional supplier"
                    row["extraction_sha256"] = fingerprint(row["extraction"])
                    witness["blind_row_sha256"] = fingerprint(row)
                    witness["logical_input_sha256"] = fingerprint({"extraction": row["extraction"], "ledger": row["ledger"]})
                else:
                    witness["case_sha256"] = fingerprint("another case")
                with self.subTest(pos=pos, mutation=mutation), self.assertRaises(ValueError):
                    if pool is self.original:
                        self.reconcile(original=candidate)
                    else:
                        self.reconcile(repair=candidate)

    def test_distinct_organizer_positions_cannot_share_one_focused_case(self):
        first, second = sorted(self.repair)[:2]
        repeated = self.witnesses[first]["case_sha256"]
        self.witnesses[second]["case_sha256"] = repeated
        self.repair[second][1]["case_sha256"] = repeated
        with self.assertRaises(ValueError):
            self.reconcile()

    def test_enrollment_requires_exact_external_fingerprint_campaign_and_zero_retention(self):
        enrollment = enrollment_fixture()
        raw = canonical(enrollment)
        self.assertEqual(supply.validate_enrollment(raw, fingerprint(enrollment)), enrollment)
        with self.assertRaises(ValueError):
            supply.validate_enrollment(raw, fingerprint("other enrollment"))
        for field, value in (("repair_shard", 5), ("retained_repair_shard_rows", 1), ("replacement_rows", 10),
                             ("plan_sha256", fingerprint("different campaign"))):
            changed = {**enrollment, field: value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                supply.validate_enrollment(canonical(changed), fingerprint(changed))

    def test_supplement_policy_and_receipt_match_the_17_legacy_artifacts_and_complete_csv(self):
        outer = self.source.outer
        enrollment, legacy, policy, receipt = publication_fixture(outer)
        supply.validate_publication(policy, receipt, outer, enrollment, fingerprint(outer), fingerprint(policy), legacy)
        for field in ("focused_submission_sha256", "zero_proposal_sha256", "legacy_shards"):
            changed = deepcopy(policy)
            if field == "legacy_shards":
                changed[field][0]["manifest_sha256"] = fingerprint("different primary manifest")
            else:
                changed[field] = fingerprint("different source")
            altered_receipt = {**receipt, field: changed[field], "policy_sha256": fingerprint(changed)}
            with self.subTest(field=field), self.assertRaises(ValueError):
                supply.validate_publication(changed, altered_receipt, outer, enrollment, fingerprint(outer),
                                            fingerprint(changed), legacy)

    def test_receipt_rejects_weak_etag_wrong_counts_and_unbound_full_artifact(self):
        outer = self.source.outer
        enrollment, legacy, policy, receipt = publication_fixture(outer)
        for field, value in (("freeze_etag", 'W/"0xA4"'), ("replacement_cases", 12), ("primary_cases", 196),
                             ("full_manifest_sha256", fingerprint("another manifest"))):
            with self.subTest(field=field), self.assertRaises(ValueError):
                supply.validate_publication(policy, {**receipt, field: value}, outer, enrollment,
                                            fingerprint(outer), fingerprint(policy), legacy)

    def test_shard_receipt_and_full_publication_require_their_respective_owners(self):
        enrollment, legacy, policy, full_receipt = publication_fixture(self.source.outer)
        shard_owner = "/root/challenge/worker/combined_rollout/source_custody"
        lineage = {name: fingerprint(name) for name in (
            "zero_report_sha256", "zero_worker_sha256", "zero_inventory_sha256", "source_evidence_sha256",
            "primary_arm_sha256", "replacement_arm_sha256", "native_status_sha256", "ordered_checkpoint_etags_sha256",
        )}
        shard = SourceFixture(self.roster, shard=12).outer
        shard["shards"] = [{"shard": 12, "evidence_sha256": lineage["source_evidence_sha256"]}]
        receipt = {k: policy[k] for k in supply.PINS - {"zero_merge_source_sha256"}}
        receipt.update(lineage, version=1, phase="focused_zero_downstream_shard_verified",
                       action="publish_verified_zero_survivor_projection", owner=shard_owner, scope="shard", shard=12,
                       count=11, split_counts={"test": 11, "train": 0}, replaced_primary_cases=0, replacement_cases=11,
                       manifest_sha256=fingerprint(shard), splits=shard["splits"], native_status_etag='"0xAB"',
                       zero_namespace="synthetic/repair")
        supply.validate_repair_receipt(receipt, policy, shard)
        with self.assertRaisesRegex(ValueError, "Incorrectly attributed shard-12"):
            supply.validate_repair_receipt({**receipt, "owner": policy["owner"]}, policy, shard)
        changed = {**policy, "owner": shard_owner}
        with self.assertRaisesRegex(ValueError, "Incorrect source-policy"):
            supply.validate_publication(changed, {**full_receipt, "owner": shard_owner, "policy_sha256": fingerprint(changed)},
                                        self.source.outer, enrollment, fingerprint(self.source.outer), fingerprint(changed), legacy)


if __name__ == "__main__":
    unittest.main()
