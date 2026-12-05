"""Network-free tests for the private decision transport."""

import base64
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import decision_guest as guest


class Response(io.BytesIO):
    def __init__(self, raw=b"", *, status=200, headers=None):
        super().__init__(raw)
        self.status = status
        self.headers = headers or {}


class DecisionGuestTests(unittest.TestCase):
    def test_fixed_runtime_mounts_offline_image_and_private_inputs(self):
        args = guest.docker_command("image@sha256:abc", Path("/weights"), Path("/incoming"), Path("/output"))
        self.assertIn("--network=none", args)
        self.assertIn("--log-driver=none", args)
        self.assertIn("--read-only", args)
        self.assertIn("65534:65534", args)
        self.assertIn("PYTHONPATH=/opt/foster70", args)
        self.assertIn("type=bind,src=/weights,dst=/model,readonly", args)
        self.assertIn("type=bind,src=/incoming,dst=/audit,readonly", args)
        self.assertEqual(args[args.index("image@sha256:abc") + 1:], [
            "/audit/decision_batch.py", "--input", "/audit/input.json", "--output", "/out/sealed.json",
            "--snapshot", "/model", "--protocol", "/audit/decision_protocol.json", "--threads", "24"])
        self.assertFalse(any("AZURE" in arg or "TOKEN=" in arg for arg in args))

    def test_recovery_checks_binding_and_inner_bytes(self):
        raw = b'{"rows":[]}'
        binding = {"run_id": "test", "input_sha256": "input", "runner_sha256": "runner"}
        value = dict(binding, sealed_base64=base64.b64encode(raw).decode(), sealed_sha256=guest.sha(raw))
        guest.check_result(json.dumps(value), binding)
        for key in ("run_id", "input_sha256", "runner_sha256", "sealed_sha256", "sealed_base64"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                guest.check_result(json.dumps(dict(value, **{key: "bad"})), binding)

    def test_immutable_result_write_and_existing_object(self):
        url = guest.CONTAINER + "/test"
        protected = HTTPError(url, 412, "exists", {}, None)
        for write in (Response(status=201), protected):
            with self.subTest(write=type(write).__name__), patch.object(
                    guest.AZURE, "open", side_effect=[write, Response(b"same")]) as opened:
                guest.put_verified(url, {}, b"same")
                request = opened.call_args_list[0].args[0]
                self.assertEqual(request.method, "PUT")
                self.assertEqual(request.get_header("If-none-match"), "*")
        with patch.object(guest.AZURE, "open", side_effect=[protected, Response(b"other")]):
            with self.assertRaisesRegex(ValueError, "readback mismatch"):
                guest.put_verified(url, {}, b"same")

    def test_private_container_check_rejects_public_or_wrong_marker(self):
        with patch.object(guest.AZURE, "open", return_value=Response(
                headers={"x-ms-blob-public-access": "blob"})) as opened:
            with self.assertRaisesRegex(ValueError, "private exchange"):
                guest.check_exchange({}, "marker")
            self.assertEqual(opened.call_count, 1)
        with patch.object(guest.AZURE, "open", side_effect=[Response(), Response(b"wrong")]):
            with self.assertRaisesRegex(ValueError, "marker"):
                guest.check_exchange({}, "marker")

    def test_retry_transient_reads_and_reject_oversize(self):
        url = guest.CONTAINER + "/test"
        with patch.object(guest.AZURE, "open", side_effect=[
                HTTPError(url, 429, "slow", {}, None), Response(b"12")]), patch.object(guest.time, "sleep"):
            self.assertEqual(guest.get_small(url, {}, 2), b"12")
        with patch.object(guest.AZURE, "open", return_value=Response(b"123")):
            with self.assertRaisesRegex(ValueError, "size"):
                guest.get_small(url, {}, 2)

    def test_identity_and_input_digest_are_bounded(self):
        client = "c7d9759a-261a-4df4-a9ff-90f835385fc6"
        uid = "bab83c70-d261-46a1-b4c6-c7299e7e66ab"
        guest.validate_ids(client, uid, "f" * 64)
        for values in ((client, "../" + uid, "f" * 64), (client + "/", uid, "f" * 64),
                       (client, uid, "a" * 63), (client, uid, "a/" * 32)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                guest.validate_ids(*values)


if __name__ == "__main__":
    unittest.main()
