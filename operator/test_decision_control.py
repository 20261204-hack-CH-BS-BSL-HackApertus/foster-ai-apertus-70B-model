"""Offline controller checks using synthetic bytes and a fake Azure exchange."""

import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import decision_control as control


RUN = "0257015a-2590-4000-b6f4-6b4ebc6c546b"
SOURCE = {"decision_batch.py": b"runner", "decision_protocol.json": b"protocol", "decision_inputs.py": b"projector"}
INPUT = b'{"synthetic":"test-only"}'


def envelope():
    binding = control.bindings(RUN, INPUT, SOURCE)
    seal = {key: binding[key] for key in ("runner_sha256", "input_sha256", "protocol_sha256", "image")}
    seal.update(native_calls=8, rows=[{} for _ in range(8)], checkpoint_manifest_sha256=control.MANIFEST)
    raw = control.encoded(seal)
    receipt = dict(binding, profile="cpu-bf16", threads=24, network="none", manifest_sha256=control.MANIFEST,
                   checkpoint_source="downloaded", setup_s=10, staging_s=50, batch_s=60,
                   sealed_base64=base64.b64encode(raw).decode(), sealed_sha256=control.sha(raw))
    return binding, raw, receipt


class DecisionControlTest(unittest.TestCase):
    def test_only_exact_frozen_input_is_accepted_before_transmission(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(control, "FROZEN_INPUT", control.sha(INPUT)):
            path = Path(folder) / "input.json"
            path.write_bytes(INPUT)
            self.assertEqual(control.checked_input(path), INPUT)
            path.write_bytes(INPUT + b" ")
            with self.assertRaises(control.OperatorError):
                control.checked_input(path)

    def test_result_collection_is_idempotent_and_manifest_contains_no_payload(self):
        binding, raw, value = envelope()
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            result = control.encoded(value), '"etag-a"'
            control.save_result(result, binding, output)
            control.save_result(result, binding, output)
            metadata = json.loads((output / "transport.json").read_bytes())
            self.assertEqual((output / "sealed.json").read_bytes(), raw)
            self.assertEqual(metadata["result_etag"], '"etag-a"')
            self.assertEqual(metadata["transport_envelope_sha256"], control.sha(result[0]))
            self.assertNotIn("sealed_base64", metadata)
            self.assertNotIn("rows", metadata)
            with self.assertRaises(control.OperatorError):
                control.immutable(output / "sealed.json", b"replacement")

    def test_rejects_wrong_input_software_image_or_digest(self):
        binding, _, value = envelope()
        for field in ("input_sha256", "inputs_source_sha256", "runner_sha256", "protocol_sha256", "image",
                      "run_id", "sealed_sha256", "network", "threads", "profile", "manifest_sha256"):
            with self.subTest(field=field), self.assertRaises(control.OperatorError):
                control.sealed_contents(control.encoded(dict(value, **{field: "changed"})), binding)

    def test_rejects_duplicate_keys_or_shorter_seal_even_when_outer_hash_matches(self):
        binding, raw, receipt = envelope()
        for inner in (b'{"schema":1,"schema":2}', control.encoded(dict(json.loads(raw), native_calls=7))):
            changed = dict(receipt, sealed_base64=base64.b64encode(inner).decode(), sealed_sha256=control.sha(inner))
            with self.assertRaises(control.OperatorError):
                control.sealed_contents(control.encoded(changed), binding)

    def test_launch_carries_only_reviewed_sources_and_one_hash_for_private_input(self):
        binding = control.bindings(RUN, INPUT, SOURCE)
        script = control.launch_script(SOURCE, RUN, binding)
        self.assertIn(binding["input_sha256"], script)
        self.assertNotIn("test-only", script)
        self.assertNotIn(base64.b64encode(INPUT).decode(), script)
        self.assertIn("RuntimeMaxSec=40min", script)
        self.assertIn("foster70-decision foster70-stage", script)
        self.assertLess(script.index("PREVIOUSLY_DISPATCHED"), script.index("systemd-run"))

    def test_etag_fences_exact_range_and_oversize_is_rejected_before_download(self):
        calls = []

        def azure_blob(action, _name, *args):
            calls.append((action, *args))
            if action == "exists":
                return True
            if action == "show":
                return {"size": len(INPUT), "etag": '"version"'}
            target = Path(args[args.index("--file") + 1])
            target.write_bytes(INPUT)

        with tempfile.TemporaryDirectory() as folder, patch.object(control, "blob", side_effect=azure_blob):
            self.assertEqual(control.fetch("example/input.json", Path(folder)), (INPUT, '"version"'))
            download = calls[-1]
            for option, value in [("--if-match", '"version"'), ("--start-range", "0"), ("--end-range", str(len(INPUT) - 1))]:
                self.assertEqual(download[download.index(option) + 1], value)
            with patch.object(control, "LIMIT", 2), self.assertRaises(control.OperatorError):
                control.fetch("example/input.json", Path(folder))
            self.assertEqual(calls[-1][0], "show")

    def test_cleanup_reconciles_both_versions_after_persisting_a_verified_seal(self):
        binding, _, receipt = envelope()
        blobs = {"input.json": (INPUT, '"in"'), "result.json": (control.encoded(receipt), '"out"')}
        deletions = []
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            scratch = root / "tmp/foster-70b-comparison-20261205"
            private = scratch / "inputs/input.json"
            private.parent.mkdir(parents=True)
            private.write_bytes(INPUT)
            dest = scratch / RUN
            dest.mkdir()
            (dest / "binding.json").write_bytes(control.encoded(binding))

            def fake_blob(action, name, *args):
                key = name.rsplit("/", 1)[-1]
                if action == "delete":
                    self.assertTrue((dest / "sealed.json").exists())
                    self.assertEqual(args[args.index("--if-match") + 1], blobs[key][1])
                    deletions.append(key)
                    del blobs[key]
                elif action == "exists":
                    return key in blobs
                else:
                    self.fail(f"Unexpected blob operation {action}")

            with (patch.object(Path, "cwd", return_value=root),
                  patch.object(control, "HERE", root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator"),
                  patch.object(control, "FROZEN_INPUT", control.sha(INPUT)),
                  patch.object(control, "source_files", return_value=SOURCE),
                  patch.object(control, "private_storage"),
                  patch.object(control, "fetch", side_effect=lambda name, _: blobs.get(name.rsplit("/", 1)[-1])),
                  patch.object(control, "blob", side_effect=fake_blob)):
                self.assertEqual(control.operate("cleanup", scratch, RUN, private), "cleaned")
                self.assertEqual(control.operate("cleanup", scratch, RUN, private), "cleaned")
                self.assertEqual(control.operate("start", scratch, RUN, private), "previously completed or closed")
                self.assertEqual(deletions, ["input.json", "result.json"])


if __name__ == "__main__":
    unittest.main()
