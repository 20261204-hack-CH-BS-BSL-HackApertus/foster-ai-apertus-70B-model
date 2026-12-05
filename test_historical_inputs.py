"""Fictional cases for the fixed historical projection. The suite needs no private documents."""

from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

import historical_inputs as hi


def sample(index):
    issuer = {"name": "Example", "uid": None,
              "address": dict.fromkeys(("street", "house_number", "zip", "city", "country"))}
    extraction = {"issuer": issuer, "payment": {"iban": None, "reference": None},
                  "number": str(index), "issued_on": None, "due_on": None,
                  "subtotal": None, "total": 72.25, "currency": "CHF"}
    ledger = dict.fromkeys(("printed_uid_matches_vendor", "printed_iban_matches_vendor",
                            "printed_name_matches_vendor", "paid_before_invoice_issue"))
    ledger.update(blacklist_match=False, vendor_match_count=0)
    witness = {"split": "train", "ordinal": index, "shard": index % 2, "etag": "synthetic",
               "id": f"doc-{index:012x}", "pdf_sha256": hi.fingerprint(["pdf", index]),
               "source_checkpoint_sha256": hi.fingerprint(["original", index])}
    doc = {k: witness[k] for k in ("split", "id", "pdf_sha256", "source_checkpoint_sha256")}
    doc.update(extraction=extraction, flags_sha256=hi.fingerprint(ledger), status="accepted",
               decision="historical-answer", disposition="historical-answer", field_review="prior-review")
    meta = dict.fromkeys(hi.CHECKPOINT_BINDINGS, "fixture")
    meta.update(version=1, phase="panel", ledger_sha256=hi.LEDGER)
    checkpoint = {**meta, "shard": witness["shard"], "document": doc, "lookup": ledger}
    witness["checkpoint_sha256"] = hi.fingerprint(checkpoint)
    return witness, checkpoint, meta


class FocusedInputTests(unittest.TestCase):
    def test_projection_only_carries_predicted_extraction_and_issue_date_lookup(self):
        witness, checkpoint, meta = sample(3)
        row = hi.blind_row(witness, hi.canonical(checkpoint), meta)
        self.assertEqual(set(row), {"id", "pdf_sha256", "extraction_sha256", "flags_sha256", "extraction", "ledger"})
        self.assertEqual(row["extraction"], checkpoint["document"]["extraction"])
        self.assertEqual(row["ledger"], checkpoint["lookup"])
        self.assertNotIn(b"historical-answer", hi.canonical(row))
        self.assertNotIn(b"prior-review", hi.canonical(row))
        self.assertIsNone(row["ledger"]["paid_before_invoice_issue"])

    def test_rehashed_wrong_record_or_nested_decision_is_refused(self):
        witness, original, meta = sample(1)
        for section, key, value in (("root", "manifest_sha256", "replaced"), ("document", "pdf_sha256", "0"*64),
                                    ("document", "source_checkpoint_sha256", "1"*64), ("lookup", "blacklist_match", True),
                                    ("lookup", "disposition", "prior"), ("issuer", "disposition", "prior")):
            case = deepcopy(original)
            target = case if section == "root" else case["document"]["extraction"]["issuer"] if section == "issuer" else case[section]
            target[key] = value
            with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                hi.blind_row({**witness, "checkpoint_sha256": hi.fingerprint(case)}, hi.canonical(case), meta)
        with self.assertRaisesRegex(ValueError, "source packet bytes"):
            hi.blind_row(witness, hi.canonical(original) + b"\n", meta)

    def test_full_projection_authenticates_originals_membership_order_and_final_packet(self):
        samples = [sample(i) for i in range(24)]
        witnesses = [w for w, _, _ in samples]
        originals = [{**{k: w[k] for k in ("ordinal", "id", "pdf_sha256")},
                      "checkpoint_sha256": w["source_checkpoint_sha256"]} for w in witnesses]
        baseline = hi.canonical({"blind_baseline": {"rows": originals}}) + b"\n"
        baseline_sha = sha256(baseline).hexdigest()
        manifest = {**samples[0][2], "rows": witnesses, "frozen_baseline_sha256": baseline_sha}
        focus_sha = hi.fingerprint(manifest)
        ids = [w["id"] for w in witnesses]
        cohort = hi.fingerprint(sorted(ids))
        rows = [hi.blind_row(w, hi.canonical(c), m) for w, c, m in samples]
        packet = {"schema": 1, "rows": rows, "source_predictions_sha256": focus_sha,
                  "source_evidence_sha256": baseline_sha, "cohort_sha256": cohort, "ledger_sha256": hi.LEDGER}
        def load(witness):
            return hi.canonical(samples[witness["ordinal"]][1])
        with patch.multiple(hi, BASELINE=baseline_sha, FOCUSED=focus_sha, COHORT=cohort,
                            ORDER=hi.fingerprint(ids), INPUT_SHA=hi.fingerprint(packet)):
            raw = hi.canonical(manifest)
            self.assertEqual(hi.project(raw, load, baseline), packet)
            with self.assertRaisesRegex(ValueError, "original freeze bytes"):
                hi.project(raw, load, baseline[:-1])
            with patch.object(hi, "ORDER", "0"*64), self.assertRaisesRegex(ValueError, "membership or order"):
                hi.project(raw, load)
            with patch.object(hi, "INPUT_SHA", "0"*64), self.assertRaisesRegex(ValueError, "registered historical input"):
                hi.project(raw, load)


if __name__ == "__main__":
    unittest.main()
