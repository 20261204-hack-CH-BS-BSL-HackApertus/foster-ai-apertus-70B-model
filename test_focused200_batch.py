"""Exercise focused native dispatch and crash recovery using generated synthetic inputs."""

from contextlib import ExitStack
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import focused200_batch as batch
from decision_batch import PROTOCOL_SHA, REFERENCES, messages_for, read_bound
from decision_inputs import canonical, fingerprint


PROTOCOL = Path(__file__).with_name("decision_protocol.json")
INITIAL = "4" * 64
BINDING = "5" * 64
ENVELOPE = "6" * 64
VM = "11111111-1111-4111-8111-111111111111"


def fixture(size):
    protocol = read_bound(PROTOCOL, PROTOCOL_SHA)
    roster, rows = [], []
    for i in range(size):
        ident = f"doc-{i:012x}"
        pdf = fingerprint(["synthetic-pdf", i])
        organizer = i // 2 * 18 + i % 2
        roster.append({"id": ident, "pdf_sha256": pdf, "ordinal": organizer, "shard": organizer % 18,
                       "split_ordinal": i, "source_checkpoint_sha256": fingerprint(["checkpoint", i])})
        extraction, ledger = {"number": str(i)}, {"synthetic_flag": False}
        rows.append({"id": ident, "pdf_sha256": pdf, "extraction": extraction, "ledger": ledger,
                     "extraction_sha256": fingerprint(extraction), "flags_sha256": fingerprint(ledger)})
    packet = {"schema": 1, "run_id": batch.RUN_ID, "rows": rows}
    binding = {k: "a" * 64 for k in batch.BINDING_FIELDS}
    binding.update({"run_id": batch.RUN_ID, "scope": "focused_competition_test_200", "row_count": size,
                    "input_bytes": len(canonical(packet)), "input_sha256": fingerprint(packet),
                    "inference_protocol_sha256": PROTOCOL_SHA,
                    "ordered_prompts_sha256": fingerprint([fingerprint(messages_for(r, protocol)) for r in rows])})
    witnesses = [fingerprint(["witness", i]) for i in range(size)]
    return roster, (packet, binding, BINDING, witnesses)


class FocusedRunnerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))
        self.journal, self.output = self.root / "journal", self.root / "sealed.json"
        self.roster, self.full = fixture(4)
        self.calls = []
        self.stack.enter_context(patch.object(batch, "SIZE", 4))
        self.stack.enter_context(patch.dict("os.environ", FOSTER_AZURE_VM_ID=VM))
        self.stack.enter_context(patch.object(batch, "open_initial", return_value=({}, self.roster)))
        self.model = self.stack.enter_context(patch.object(batch, "NativeModel"))
        self.stack.enter_context(patch.object(batch, "answer_ids", return_value=batch.ANSWER_IDS))
        self.generate = self.stack.enter_context(patch.object(batch, "generate_one", side_effect=self.forecast))
        self.full_ready = self.stack.enter_context(patch.object(batch, "full_ready", side_effect=self.current))
        self.next_piece = self.stack.enter_context(patch.object(batch, "next_piece", side_effect=self.piece))

    def forecast(self, native, row, protocol, answers):
        index = int(row["extraction"]["number"])
        self.calls.append(index)
        self.assertEqual(answers, {1078: "N", 1089: "Y"})
        result = {k: row[k] for k in REFERENCES}
        result.update({"prompt_sha256": fingerprint(messages_for(row, protocol)),
                       "input_ids_sha256": fingerprint([37, index]), "prompt_tokens": 2, "completion_tokens": 1,
                       "native_calls": 1, "native_answer": "Y", "generated_token_id": 1089, "disposition": "pay",
                       "generation_s": 0.001})
        return {**result, "forecast_sha256": fingerprint(result)}

    def piece(self, inbox, sequence, previous, roster, initial):
        self.assertEqual((sequence, previous, initial), (1, INITIAL, INITIAL))
        rows, witnesses = self.full[0]["rows"], self.full[3]
        return [rows[1], rows[3]], [witnesses[1], witnesses[3]], 1, ENVELOPE

    def current(self, *args):
        return self.full if len(self.calls) >= 2 else None

    def stream(self, expiry="2099-01-01T00:00:00Z"):
        batch.stream(self.root / "initial.json", INITIAL, self.root, expiry, self.output, self.journal,
                     self.root, PROTOCOL, 24)

    def test_shard_dispatch_seals_in_organizer_order_and_replays_without_calls(self):
        self.stream()
        result = json.loads(self.output.read_bytes())
        self.assertEqual(self.calls, [1, 3, 0, 2])
        self.assertEqual([r["id"] for r in result["rows"]], [r["id"] for r in self.roster])
        schedule = result["execution_schedule"]
        self.assertEqual([r["ordinal"] for r in schedule], self.calls)
        self.assertEqual([r["release_sequence"] for r in schedule], [1, 1, 0, 0])
        self.assertEqual([r["case_sha256"] for r in schedule], [self.full[3][i] for i in self.calls])
        self.assertEqual(result["execution_schedule_sha256"], fingerprint(schedule))
        self.assertEqual(result["vm_id_sha256"], fingerprint(VM))
        self.assertEqual(result["native_calls"], 4)
        sealed = self.output.read_bytes()
        self.output.unlink()
        self.stream()
        self.assertEqual(self.output.read_bytes(), sealed)
        self.model.assert_called_once_with(self.root, "cpu-bf16", 24)
        self.assertEqual(self.calls, [1, 3, 0, 2])

    def test_complete_source_arriving_during_load_takes_precedence(self):
        self.full_ready.side_effect = [None, self.full, self.full]
        self.stream()
        self.assertEqual(self.calls, [0, 1, 2, 3])
        self.model.assert_called_once()
        self.assertEqual([r["release_sequence"] for r in json.loads(self.output.read_bytes())["execution_schedule"]],
                         [0, 0, 0, 0])

    def test_ambiguous_intent_prevents_any_replay_even_after_final_source_arrives(self):
        self.generate.side_effect = RuntimeError("simulated interruption after intent")
        with self.assertRaisesRegex(RuntimeError, "after intent"):
            self.stream()
        self.assertEqual(self.generate.call_count, 1)
        self.full_ready.side_effect = lambda *args: self.full
        with self.assertRaisesRegex(ValueError, "Ambiguous native call"):
            self.stream()
        self.assertEqual(self.generate.call_count, 1)
        self.assertFalse(self.output.exists())

    def test_clean_resume_reconciles_previous_shard_and_rejects_a_different_vm(self):
        def interrupted(*args):
            if len(self.calls) >= 2:
                raise RuntimeError("simulated stop between source groups")
            return None

        self.full_ready.side_effect = interrupted
        with self.assertRaisesRegex(RuntimeError, "between source groups"):
            self.stream()
        self.full_ready.side_effect = lambda *args: self.full
        with patch.dict("os.environ", FOSTER_AZURE_VM_ID="22222222-2222-4222-8222-222222222222"):
            with self.assertRaisesRegex(ValueError, "different registration or Azure VM"):
                self.stream()
        self.assertEqual(self.calls, [1, 3])
        self.stream()
        self.assertEqual(self.calls, [1, 3, 0, 2])
        self.assertEqual(self.model.call_count, 2)

    def test_mismatched_final_witness_stops_before_any_remaining_call(self):
        packet, binding, digest, witnesses = self.full
        changed = list(witnesses)
        changed[3] = "c" * 64
        self.full_ready.side_effect = lambda *args: (packet, binding, digest, changed) if len(self.calls) >= 2 else None
        with self.assertRaisesRegex(ValueError, "Committed row differs"):
            self.stream()
        self.assertEqual(self.calls, [1, 3])
        self.assertFalse(self.output.exists())

    def test_foreign_recovered_shard_envelope_stops_before_using_final_packet(self):
        def stopped(*args):
            if len(self.calls) == 2:
                raise RuntimeError("simulated clean stop")
            return None

        self.full_ready.side_effect = stopped
        with self.assertRaisesRegex(RuntimeError, "clean stop"):
            self.stream()
        self.full_ready.side_effect = lambda *args: self.full
        def changed_piece(*args):
            rows, witnesses, shard, _ = self.piece(*args)
            return rows, witnesses, shard, "e" * 64
        self.next_piece.side_effect = changed_piece
        with self.assertRaisesRegex(ValueError, "different shard envelope"):
            self.stream()
        self.assertEqual(self.calls, [1, 3])
        self.assertFalse(self.output.exists())

    def test_interrupted_final_source_cannot_switch_authenticated_closing_binding(self):
        self.full_ready.side_effect = lambda *args: self.full
        publish = batch.publish

        def interrupted(path, value):
            if path.name == "001.intent.json":
                raise RuntimeError("simulated stop before next native intent")
            return publish(path, value)

        with patch.object(batch, "publish", side_effect=interrupted):
            with self.assertRaisesRegex(RuntimeError, "before next native intent"):
                self.stream()
        self.assertEqual(self.calls, [0])
        packet, binding, _, witnesses = self.full
        self.full_ready.side_effect = lambda *args: (packet, binding, "8" * 64, witnesses)
        with self.assertRaisesRegex(ValueError, "Different final binding"):
            self.stream()
        self.assertEqual(self.calls, [0])
        self.assertFalse(self.output.exists())

    def test_tampered_native_receipt_is_rejected_before_loading_on_recovery(self):
        self.stream()
        done = self.journal / "001.done.json"
        receipt = json.loads(done.read_bytes())
        receipt["forecast"]["generation_s"] = 999
        receipt["completion_sha256"] = fingerprint({k: v for k, v in receipt.items() if k != "completion_sha256"})
        done.write_bytes(canonical(receipt))
        with self.assertRaisesRegex(ValueError, "Native forecast digest"):
            self.stream()
        self.model.assert_called_once()
        self.assertEqual(self.generate.call_count, 4)

    def test_contention_and_expiry_dispatch_nothing(self):
        with batch.locked(self.journal):
            with self.assertRaisesRegex(ValueError, "already holds"):
                self.stream()
        with self.assertRaisesRegex(ValueError, "deadline"):
            self.stream(expiry="2000-01-01T00:00:00Z")
        self.model.assert_not_called()
        self.generate.assert_not_called()

    def test_eager_full_200_preserves_every_native_forecast_on_retry(self):
        _, (packet, binding, _, _) = fixture(200)
        with patch.object(batch, "SIZE", 200), patch.object(batch, "validated", return_value=(packet, binding)):
            for _ in range(2):
                batch.run(self.root, self.root, BINDING, self.output, self.journal, self.root, PROTOCOL, 24)
        self.assertEqual(self.calls, list(range(200)))
        self.assertEqual(json.loads(self.output.read_bytes())["native_calls"], 200)
        self.model.assert_called_once()


if __name__ == "__main__":
    unittest.main()
