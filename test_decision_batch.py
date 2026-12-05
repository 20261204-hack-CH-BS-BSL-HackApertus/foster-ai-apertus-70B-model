"""Check the blinded scorer's model-facing inputs, one-token generation and byte seals."""

from hashlib import sha256
import json
from pathlib import Path
import unittest

from decision_batch import PROTOCOL_SHA, answer_ids, generate_one, messages_for, read_bound
from decision_inputs import fingerprint


class TokenBatch(dict):
    @property
    def input_ids(self):
        return self["input_ids"]

    def to(self, device):
        self["input_ids"] = self.input_ids.to(device)
        return self


class Tokenizer:
    def encode(self, value, add_special_tokens):
        assert add_special_tokens is False
        return [{"Y": 22, "N": 17}[value]]

    def decode(self, ids, skip_special_tokens):
        assert skip_special_tokens is False
        return {22: "Y", 17: "N"}[ids[0]]

    def apply_chat_template(self, messages, **options):
        import torch
        assert options == {"add_generation_prompt": True, "enable_thinking": False,
                           "tokenize": True, "return_tensors": "pt", "return_dict": True}
        return TokenBatch(input_ids=torch.tensor([[6, 7, 8]]))


class Native:
    def __init__(self, chosen):
        self.tokenizer = Tokenizer()
        self.device = "cpu"
        self.model = self
        self.calls = 0
        self.chosen = chosen

    def generate(self, input_ids, **control):
        import torch
        self.calls += 1
        assert control.pop("prefix_allowed_tokens_fn")(0, input_ids[0]) == [17, 22]
        assert control == {"do_sample": False, "use_cache": True, "max_new_tokens": 1,
                           "num_beams": 1, "num_return_sequences": 1}
        return torch.cat([input_ids, torch.tensor([[self.chosen]])], dim=1)


class DecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.protocol = read_bound(Path(__file__).with_name("decision_protocol.json"), PROTOCOL_SHA)
        cls.row = {"id": "synthetic-held-out", "pdf_sha256": "a" * 64, "extraction_sha256": "b" * 64,
                   "flags_sha256": "c" * 64, "ledger": {"printed_name_matches_vendor": None},
                   "extraction": {"number": "fictional", "subtotal": None},
                   "disposition": "historical-private", "label": "private-gold"}

    def test_role_and_serialization(self):
        messages = messages_for(self.row, self.protocol)
        self.assertEqual([m["role"] for m in messages], ["system", "user"])
        user = messages[1]["content"]
        self.assertTrue(user.startswith(self.protocol["user_prefix"]))
        self.assertEqual(json.loads(user[len(self.protocol["user_prefix"]):]),
                         {k: self.row[k] for k in ("extraction", "ledger")})
        for private in ("historical-private", "private-gold", "synthetic-held-out", "a" * 64):
            self.assertNotIn(private, str(messages))

    def test_each_native_answer_and_seal(self):
        for token, letter, expected in [(17, "N", "not_pay"), (22, "Y", "pay")]:
            native = Native(token)
            result = generate_one(native, self.row, self.protocol, answer_ids(native.tokenizer, self.protocol))
            self.assertEqual((result["completion_tokens"], result["native_calls"], native.calls), (1, 1, 1))
            self.assertEqual((result["disposition"], result["native_answer"], result["generated_token_id"]),
                             (expected, letter, token))
            self.assertEqual(result["prompt_sha256"], fingerprint(messages_for(self.row, self.protocol)))
            self.assertEqual(result["input_ids_sha256"], fingerprint([6, 7, 8]))
            forecast = result.pop("forecast_sha256")
            self.assertEqual(forecast, fingerprint(result))

    def test_unexpected_generation_fails_without_retry(self):
        native = Native(99)
        with self.assertRaisesRegex(ValueError, "answer constraint"):
            generate_one(native, self.row, self.protocol, answer_ids(native.tokenizer, self.protocol))
        self.assertEqual(native.calls, 1)

    def test_ambiguous_or_multitoken_answers_are_refused(self):
        tokenizer = Tokenizer()
        tokenizer.encode = lambda letter, add_special_tokens: [22, 17]
        with self.assertRaisesRegex(ValueError, "exactly one"):
            answer_ids(tokenizer, self.protocol)

    def test_changed_release_bytes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "artifact digest"):
            read_bound(Path(__file__).with_name("decision_protocol.json"), sha256(b"other").hexdigest())


if __name__ == "__main__":
    unittest.main()
