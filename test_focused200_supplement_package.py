"""Round-trip the separately authorized 208-checkpoint package with synthetic files."""

from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import focused200_supplement_evidence as audit
from test_focused200_supplement_evidence import POLICY, PRIMARY, ZERO, csv_bytes, serialized, shard_scope


def raw(value):
    return serialized(value).encode("utf-8")


def pin(value):
    return sha256(raw(value)).hexdigest()


def reference(checkpoint, etag, clock):
    return {"sha256": checkpoint, "etag": f'"0x{etag:X}"', "size": 60,
            "created_utc": clock, "written_utc": clock}


class SyntheticPackage:
    def __init__(self, folder):
        self.folder = folder
        self.policy = {**POLICY, "zero_registration_sha256": pin("registered-recovery")}
        self.rows, self.roster, self.witnesses, self.cases = [], [], [], {}
        scopes = [shard_scope(n) for n in range(18)]
        self.frozen = {**audit.AUTHORITY, "version": 1, "phase": audit.PHASE, "purpose": "tournament_exploratory",
                       "formal_confirmation_status": "inconclusive",
                       "registration_sha256": self.policy["zero_registration_sha256"],
                       "primary_prefix": PRIMARY, "repair_prefix": ZERO, "coverage": {"test": 200, "train": 8},
                       "rows": [], "shards": scopes, "objects": {}}
        for i in range(208):
            meta = self.source_row(i)
            self.frozen["rows"].append(meta)
            if meta["split"] == "test":
                self.test_case(meta)

    def source_row(self, i):
        n = i % 18
        repair = n == 12
        split = "test" if i < 200 else "train"
        name = f"doc-{i:012x}"
        scope = self.frozen["shards"][n]
        arm = scope["repair" if repair else "original"]
        row_key = f"{ZERO}/shards/12/rows/{split}/{name}.json" if repair else f"{PRIMARY}/outputs/rows/{split}/{name}.json"
        journal = f"{ZERO}/shards/12/journal/{i}.json" if repair else f"{PRIMARY}/journal/{n}/{i}.json"
        clock = "2026-12-05T03:05:01Z" if repair else "2026-12-05T03:00:01Z"
        objects = self.frozen["objects"]
        checkpoint = pin(["native", i])
        objects[row_key] = reference(checkpoint, 1000 + i, clock)
        objects[journal] = reference(pin(["journal", i]), 2000 + i, clock)
        objects[scope["status_or_closure_key"]] = reference(pin(["status", n]), 3000 + n, clock)
        return {"id": name, "split": split, "pdf_sha256": pin(["pdf", i]),
                "source_checkpoint_sha256": pin(["prior", i]), "checkpoint_sha256": checkpoint,
                "shard": n, "ordinal": i, "attempt": int(repair), "writer": arm["execution"],
                "writer_status": "Succeeded", "row_key": row_key, "journal_key": journal,
                "etag": objects[row_key]["etag"]}

    def test_case(self, meta):
        i = len(self.rows)
        ident = meta["id"]
        member = {k: meta[k] for k in ("id", "pdf_sha256", "source_checkpoint_sha256", "shard", "ordinal")}
        member["split_ordinal"] = i
        logical = {"extraction": {"number": str(i), "issuer": {"name": 'Société "Fictive", SA'}},
                   "ledger": {"vendor_match_count": 1}}
        row = {"id": ident, "pdf_sha256": member["pdf_sha256"], **logical,
               "extraction_sha256": pin(logical["extraction"]), "flags_sha256": pin(logical["ledger"])}
        case = {**member, **audit.AUTHORITY, "version": 1, "phase": "focused_candidate", "split": "test",
                "original_custody_sha256": audit.ORIGINAL, "ledger_sha256": audit.LEDGER,
                "extraction_sha256": row["extraction_sha256"], "flags_sha256": row["flags_sha256"],
                "focused_checkpoint_sha256": meta["checkpoint_sha256"], "focused_etag": meta["etag"],
                "producer_arm": meta["writer"], "attempt": meta["attempt"], "blind_row_sha256": pin(row),
                "logical_input_sha256": pin(logical), "source_evidence_sha256": pin(["evidence", meta["shard"]])}
        if meta["attempt"]:
            case.update(recovery_sha256=POLICY["zero_proposal_sha256"],
                        recovery_authorization_sha256=POLICY["zero_authorization_sha256"])
        self.cases[pin(case)] = case
        self.roster.append(member)
        self.rows.append(row)
        self.witnesses.append({"id": ident, "ordinal": meta["ordinal"], "split_ordinal": i,
                               "blind_row_sha256": pin(row), "logical_input_sha256": pin(logical), "case_sha256": pin(case)})

    def publish(self):
        focused = pin(self.frozen)
        csv = csv_bytes(self.rows)
        csv_pin = sha256(csv).hexdigest()
        freeze_tag = '"0xABC"'
        ref = {"version": 1, "phase": audit.PHASE, "key": ZERO + "/merged/frozen.json", "etag": freeze_tag,
               "sha256": focused}
        package_audit = {"version": 1, "phase": audit.PHASE, "purpose": "tournament_exploratory",
                         "formal_confirmation_status": "inconclusive", "coverage": {"test": 200, "train": 8}, **audit.AUTHORITY,
                         "registration_sha256": self.policy["zero_registration_sha256"], "freeze_sha256": focused,
                         "organizer_template_sha256": audit.TEMPLATE, "original_checkpoint_set_sha256": audit.ORIGINAL_CHECKPOINTS,
                         "submission_sha256": csv_pin, "fresh_200_test_score": None,
                         "shard_resolutions": [{k: s[k] for k in ("shard", "original", "repair", "resolution")}
                                               for s in self.frozen["shards"]]}
        package_audit["shard_resolutions"][12]["terminal_observed_utc"] = self.frozen["shards"][12]["terminal_observed_utc"]
        self.policy.update(focused_freeze_sha256=focused, focused_freeze_ref_sha256=pin(ref),
                           focused_audit_sha256=pin(package_audit), focused_submission_sha256=csv_pin)
        for name, obj in (("frozen.json", self.frozen), ("frozen-cloud.json", ref), ("candidate-audit.json", package_audit)):
            (self.folder / name).write_bytes(raw(obj))
        (self.folder / "submission.csv").write_bytes(csv)
        return {"freeze_etag": freeze_tag, "repair_lineage": self.frozen["shards"][12],
                "ordered_checkpoint_etags_sha256": pin([[r["checkpoint_sha256"], r["etag"]] for r in self.frozen["rows"]])}

    def verify(self, receipt):
        with patch.object(audit, "ROSTER_SHA", pin(self.roster)):
            return audit.verify_package(self.folder, self.policy, receipt, self.rows, self.witnesses, self.roster,
                                        lambda digest: raw(self.cases[digest]))


class PackageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.package = SyntheticPackage(Path(directory.name).resolve())

    def test_physical_package_matches_all_208_checkpoints_and_200_csv_extractions(self):
        receipt = self.package.publish()
        self.assertEqual(self.package.verify(receipt),
                         {"primary_cases": 197, "replacement_cases": 11, "test_cases": 200,
                          "checkpoint_etags_sha256": receipt["ordered_checkpoint_etags_sha256"],
                          "submission_sha256": self.package.policy["focused_submission_sha256"]})

    def test_rebound_case_with_a_foreign_checkpoint_fails_against_physical_freeze(self):
        witness = self.package.witnesses[12]
        original = self.package.cases[witness["case_sha256"]]
        wrong = {**original, "focused_checkpoint_sha256": pin("foreign")}
        self.package.cases[pin(wrong)] = wrong
        witness["case_sha256"] = pin(wrong)
        with self.assertRaisesRegex(ValueError, "Case differs"):
            self.package.verify(self.package.publish())

    def test_physical_csv_modified_after_package_authorization_is_rejected(self):
        receipt = self.package.publish()
        csv_path = self.package.folder / "submission.csv"
        csv_path.write_bytes(csv_path.read_bytes().replace(b",not_pay\n", b",pay\n", 1))
        with self.assertRaisesRegex(ValueError, "Different authorized CSV"):
            self.package.verify(receipt)
