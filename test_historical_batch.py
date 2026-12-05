"""Check historical cohort registration, frozen inference routing and atomic sealing."""

from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import decision_batch
import historical_batch as historical
from decision_inputs import ADDRESS_FIELDS, COMPARISONS, canonical, fingerprint


PROTOCOL = Path(__file__).with_name("decision_protocol.json")


def synthetic_row(index):
    extraction = {
        "issuer": {"name": "Synthetic supplier", "uid": None, "address": dict.fromkeys(ADDRESS_FIELDS)},
        "payment": {"iban": None, "reference": None}, "number": str(index), "issued_on": None,
        "due_on": None, "currency": "CHF", "total": None, "subtotal": None,
    }
    ledger = {**dict.fromkeys(COMPARISONS), "blacklist_match": False, "vendor_match_count": 0}
    return {
        "id": f"doc-{index:012x}", "pdf_sha256": fingerprint(["synthetic-pdf", index]),
        "extraction_sha256": fingerprint(extraction), "flags_sha256": fingerprint(ledger),
        "extraction": extraction, "ledger": ledger,
    }


class HistoricalBatchTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(TemporaryDirectory()))
        self.input = self.directory / "synthetic.json"
        self.output = self.directory / "sealed.json"
        rows = [synthetic_row(i) for i in range(24)]
        cohort = fingerprint(sorted(row["id"] for row in rows))
        self.stack.enter_context(patch.object(historical, "COHORT", cohort))
        self.stack.enter_context(patch.dict(historical.BINDINGS, cohort_sha256=cohort))
        self.packet = {"schema": 1, **historical.BINDINGS, "rows": rows}
        data = canonical(self.packet)
        self.input.write_bytes(data)
        self.stack.enter_context(patch.object(historical, "INPUT_SHA", sha256(data).hexdigest()))

    def run_fixture(self, threads=24):
        historical.run(self.input, self.output, self.directory, PROTOCOL, threads)

    def test_rejects_unregistered_source_or_eight_row_cohort(self):
        for key, value in (("source_predictions_sha256", decision_batch.BINDINGS["source_predictions_sha256"]),
                           ("source_evidence_sha256", decision_batch.BINDINGS["source_evidence_sha256"]),
                           ("cohort_sha256", decision_batch.BINDINGS["cohort_sha256"])):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "input provenance"):
                historical.validated_rows({**self.packet, key: value})
        with self.assertRaisesRegex(ValueError, "24 historical rows"):
            historical.validated_rows({**self.packet, "rows": self.packet["rows"][:8]})

    def test_rejects_changed_flags_fields_and_duplicate_identities(self):
        first, *others = self.packet["rows"]
        mutations = (
            ({**first, "flags_sha256": "0" * 64}, "Changed invoice evidence"),
            ({**first, "extraction": {**first["extraction"], "number": "changed"}}, "Changed invoice evidence"),
            ({**first, "pdf_sha256": "x"}, "row provenance"),
            ({**first, "prior_decision": "fixture"}, "row provenance"),
            ({**first, "id": others[0]["id"]}, "Changed historical cohort"),
        )
        for changed, error in mutations:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                historical.validated_rows({**self.packet, "rows": [changed, *others]})

    def test_changed_bytes_or_thread_count_fail_before_loading_weights(self):
        with patch.object(historical, "NativeModel") as native:
            with self.assertRaisesRegex(ValueError, "CPU configuration"):
                self.run_fixture(threads=1)
            self.input.write_bytes(self.input.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "artifact digest"):
                self.run_fixture()
            native.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_exactly_one_dispatch_per_row_and_historical_seal(self):
        seen = []
        captured = {}
        original = decision_batch.read_bound(PROTOCOL, decision_batch.PROTOCOL_SHA)

        def dispatch(native, row, protocol, answers):
            seen.append(row["id"])
            captured.update(protocol)
            self.assertEqual(decision_batch.messages_for(row, protocol),
                             decision_batch.messages_for(row, original))
            self.assertEqual(answers, {1078: "N", 1089: "Y"})
            return {"id": row["id"], "native_calls": 1}

        self.assertIs(historical.generate_one, decision_batch.generate_one)
        self.assertIs(historical.answer_ids, decision_batch.answer_ids)
        with patch.object(historical, "NativeModel") as native, \
                patch.object(historical, "answer_ids", return_value=historical.ANSWER_IDS), \
                patch.object(historical, "generate_one", side_effect=dispatch) as generator:
            self.run_fixture()
            sealed_bytes = self.output.read_bytes()
            with self.assertRaisesRegex(ValueError, "already sealed"):
                self.run_fixture()
            native.assert_called_once_with(self.directory, "cpu-bf16", 24)
            self.assertEqual(generator.call_count, 24)
        self.assertEqual(self.output.read_bytes(), sealed_bytes)
        result = json.loads(sealed_bytes)
        self.assertEqual(seen, [row["id"] for row in self.packet["rows"]])
        self.assertEqual(seen, [row["id"] for row in result["rows"]])
        self.assertEqual((result["run_id"], result["native_calls"], result["input_sha256"]),
                         (historical.RUN_ID, 24, fingerprint(self.packet)))
        self.assertEqual(result["protocol_sha256"], decision_batch.PROTOCOL_SHA)
        self.assertEqual(result["answer_token_ids"], {"Y": 1089, "N": 1078})
        self.assertTrue(all(result[key] == value for key, value in historical.BINDINGS.items()))
        self.assertTrue({"scope", "selection", *historical.BINDINGS}.isdisjoint(captured))

    def test_native_token_mismatch_or_generation_failure_leaves_no_seal(self):
        with patch.object(historical, "NativeModel"), \
                patch.object(historical, "answer_ids", return_value={1: "N", 2: "Y"}), \
                patch.object(historical, "generate_one") as generator:
            with self.assertRaisesRegex(ValueError, "decision tokens"):
                self.run_fixture()
            generator.assert_not_called()
        denied = Mock(side_effect=ValueError("synthetic failed call"))
        with patch.object(historical, "NativeModel"), \
                patch.object(historical, "answer_ids", return_value=historical.ANSWER_IDS), \
                patch.object(historical, "generate_one", denied):
            with self.assertRaisesRegex(ValueError, "synthetic failed call"):
                self.run_fixture()
        self.assertEqual(denied.call_count, 1)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
