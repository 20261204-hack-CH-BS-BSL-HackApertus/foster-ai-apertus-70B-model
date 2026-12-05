"""Synthetic tests for the strict eight-document input projection."""

from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

import decision_inputs as di


def pair(index):
    ledger = {key: None for key in di.COMPARISONS}
    ledger.update(vendor_match_count=1, blacklist_match=False, printed_iban_matches_vendor=True)
    extraction = {
        "number": "fixture-" + str(index), "issued_on": "2025-12-01", "due_on": None, "currency": "CHF",
        "issuer": {"name": "Société fictive", "uid": None, "address": dict.fromkeys(di.ADDRESS_FIELDS)},
        "payment": {"iban": None, "reference": None}, "subtotal": 12.0, "total": 12.5,
    }
    row = {"id": f"doc-{index:012x}", "pdf_sha256": di.fingerprint(["pdf", index]),
           "extraction": extraction, "flags_sha256": di.fingerprint(ledger), "split": "train", "status": "accepted",
           "disposition": "prior-only", "decision": {"raw": "previous-response-only"}}
    payload = {"as_of_issue_registry": ledger, "printed_status": {"marker": "capture-only"},
               "amounts_dates_currency": {"marker": "derived-only"}, "creditor_iban_checksum_valid": False}
    evidence = {"source": "rendered_pdf", "prompt": "Fixture\n" + di.canonical(payload).decode() + "\nDecision:"}
    capture = {"id": row["id"], "pdf_sha256": row["pdf_sha256"], "checkpoint_sha256": di.fingerprint(row),
               "evidence": evidence, "original": "prior-only", "original_receipt_sha256": di.fingerprint(row["decision"])}
    return row, capture


class BlindProjectionTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(di, "EVIDENCE_PREAMBLE", sha256(b"Fixture").hexdigest())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.row, self.capture = pair(1)

    def test_projection_excludes_all_prior_decisions_and_derived_evidence(self):
        projected = di.blind_row(self.row, self.capture)
        self.assertEqual(set(projected), {"id", "pdf_sha256", "extraction_sha256", "flags_sha256",
                                         "extraction", "ledger"})
        self.assertEqual(projected["extraction"], self.row["extraction"])
        self.assertEqual(projected["extraction_sha256"], di.fingerprint(self.row["extraction"]))
        self.assertIsNone(projected["ledger"]["paid_before_invoice_issue"])
        self.assertEqual(projected["flags_sha256"], di.fingerprint(projected["ledger"]))
        for marker in (b"prior-only", b"previous-response-only", b"capture-only", b"derived-only"):
            self.assertNotIn(marker, di.canonical(projected))

    def test_row_identity_and_original_checkpoint_are_independent_bindings(self):
        for field in ("id", "pdf_sha256", "checkpoint_sha256"):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "Mismatched"):
                    di.blind_row(self.row, {**self.capture, field: "mismatch"})

    def test_frozen_grammar_and_as_of_registry_digest_are_required(self):
        evidence = self.capture["evidence"]
        for original, modified in (("Fixture", "Changed"), ("Decision:", "Forecast:"),
                                   ('"vendor_match_count":1', '"vendor_match_count":2'),
                                   ('"printed_status":', '"other_status":')):
            with self.subTest(original=original):
                capture = {**self.capture, "evidence": {**evidence, "prompt": evidence["prompt"].replace(original, modified)}}
                with self.assertRaises(ValueError):
                    di.blind_row(self.row, capture)

    def test_recursive_extraction_fields_reject_extra_labels_and_nested_objects(self):
        extraction = self.row["extraction"]
        for field in ("issuer", "address", "payment"):
            candidate = deepcopy(extraction)
            nested = candidate["issuer"]["address"] if field == "address" else candidate[field]
            nested["decision"] = "prior-only"
            with self.subTest(field=field), self.assertRaises(ValueError):
                di.validate_extraction(candidate)
        with self.assertRaises(ValueError):
            di.validate_extraction({**extraction, "number": {"decision": "prior-only"}})
        with self.assertRaises(ValueError):
            di.validate_extraction({**extraction, "total": True})

    def test_registry_preserves_unknown_and_rejects_extra_labels_or_numeric_booleans(self):
        flags = di.ledger_from_capture(self.capture["evidence"])
        self.assertIsNone(flags["paid_before_invoice_issue"])
        for bad in ({"vendor_match_count": True}, {"blacklist_match": 0},
                    {"printed_uid_matches_vendor": 1}, {"disposition": "prior-only"}):
            with self.subTest(fields=tuple(bad)), self.assertRaises(ValueError):
                di.validate_ledger({**flags, **bad})

    def test_paired_packet_keeps_source_order_and_verifies_exact_membership_and_raw_hash(self):
        pairs = [pair(i) for i in reversed(range(8))]
        rows, captures = map(list, zip(*pairs))
        predictions = {"phase": "exploratory_train_only", "ledger_sha256": di.LEDGER, "documents": rows}
        left = di.canonical(predictions)
        left_hash = sha256(left).hexdigest()
        evidence = {"stage_output": "pdf-evidence", "release_sha256": di.EVIDENCE_RELEASE,
                    "data": {"combined_sha256": left_hash, "rows": captures}}
        right = di.canonical(evidence)
        expected_ids = [r["id"] for r in rows]
        with patch.multiple(di, PREDICTIONS=left_hash, EVIDENCE=sha256(right).hexdigest(),
                            COHORT=di.fingerprint(sorted(expected_ids))):
            public = di.project(left, right)
            self.assertEqual([r["id"] for r in public["rows"]], expected_ids)
            self.assertEqual(public["schema"], 1)
            with self.assertRaisesRegex(ValueError, "source packet bytes"):
                di.project(left + b"\n", right)
            with patch.object(di, "COHORT", "0" * 64), self.assertRaisesRegex(ValueError, "cohort membership"):
                di.project(left, right)


if __name__ == "__main__":
    unittest.main()
