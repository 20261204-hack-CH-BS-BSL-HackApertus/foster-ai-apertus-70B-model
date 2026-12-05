"""Offline tests for the single registered historical batch and its Azure handoff."""

import base64
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import historical_guest as guest


CLIENT = "c7d9759a-261a-4df4-a9ff-90f835385fc6"
VM = "10634419-ac60-4305-b081-a52420ecae15"
REGISTRATION = "c" * 64
URL = guest.transport.CONTAINER + "/test"


class Head(io.BytesIO):
    def __init__(self, headers):
        super().__init__()
        self.status = 200
        self.headers = headers


def fixture():
    binding = dict(run_id=guest.RUN_ID, input_sha256=guest.INPUT_SHA, runner_sha256="runner",
                   protocol_sha256="policy", image="pinned", vm_id=VM, registration_sha256=REGISTRATION)
    records = [dict(id=str(index), native_calls=1, completion_tokens=1) for index in range(24)]
    seal = {key: binding[key] for key in ("run_id", "input_sha256", "runner_sha256", "protocol_sha256", "image")}
    return binding, dict(seal, rows=records, native_calls=24)


class HistoricalGuestTests(unittest.TestCase):
    def test_absolute_generation_cutoff_has_vm_local_hard_kill_and_headroom(self):
        now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
        stop = now + timedelta(minutes=25, microseconds=350000)
        with patch.object(guest, "datetime", wraps=datetime) as clock, patch.object(guest.subprocess, "run") as invoke:
            clock.now.return_value = now
            cutoff = guest.arm_cutoff(stop.isoformat())
            self.assertEqual(cutoff, datetime(2026, 12, 5, 12, 24, 55, tzinfo=timezone.utc))
            timer, active = (item.args[0] for item in invoke.call_args_list)
            self.assertIn("--on-calendar=2026-12-05 12:24:55 UTC", timer)
            self.assertIn("--timer-property=AccuracySec=1ms", timer)
            self.assertIn("/usr/bin/systemctl kill --signal=KILL " + guest.SERVICE, timer[-1])
            self.assertIn("/usr/bin/docker rm -f " + guest.WORKER + " foster70-stage", timer[-1])
            self.assertEqual(active, ["systemctl", "is-active", "--quiet", guest.TIMER + ".timer"])
        for stamp in ((now + timedelta(seconds=6)).isoformat(), (now + timedelta(minutes=34)).isoformat(),
                      "2026-12-05T12:05:00", "2026-12-05T12:05:00+01:00"):
            with self.subTest(stop_at=stamp), self.assertRaises(ValueError):
                guest.local_cutoff(stamp, now)

    def test_staging_that_finishes_too_late_never_starts_the_model(self):
        past = datetime.now(timezone.utc) - timedelta(seconds=2)
        with tempfile.TemporaryDirectory() as workspace, patch.object(guest, "HERE", Path(workspace)), patch.object(
                guest.os, "chown"), patch.object(guest.subprocess, "run") as docker:
            for name in guest.SOURCES.values():
                (Path(workspace) / name).write_bytes(b"synthetic source")
            marker = Path(workspace) / "started"
            with self.assertRaisesRegex(RuntimeError, "deadline has passed"):
                guest.infer("synthetic-image", Path("/weights"), b"fixture", marker, {}, past)
            self.assertFalse(marker.exists())
            docker.assert_not_called()

    def test_registration_pins_run_input_and_vm_from_imds(self):
        guest.identities(CLIENT, guest.RUN_ID, guest.INPUT_SHA, REGISTRATION)
        for args in ((CLIENT, CLIENT, guest.INPUT_SHA, REGISTRATION),
                     (CLIENT, guest.RUN_ID, "0" * 64, REGISTRATION),
                     (CLIENT, guest.RUN_ID, guest.INPUT_SHA, "wrong")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                guest.identities(*args)
        infra = Mock()
        infra.endpoint.return_value = VM.encode()
        self.assertEqual(guest.instance_id(infra), VM)
        url, = infra.endpoint.call_args.args
        self.assertIn("/instance/compute/vmId?", url)
        self.assertEqual(infra.endpoint.call_args.kwargs["headers"], {"Metadata": "true"})
        self.assertTrue(infra.endpoint.call_args.kwargs["direct"])
        infra.endpoint.return_value = b"invalid"
        with self.assertRaises(ValueError):
            guest.instance_id(infra)

    def test_input_is_conditionally_read_after_all_identity_metadata_match(self):
        raw = b"fixture"
        sha = guest.transport.sha(raw)
        tag = '"0xABC123"'
        expected = {"Content-Length": str(len(raw)), "ETag": tag, "x-ms-meta-runid": guest.RUN_ID,
                    "x-ms-meta-vmid": VM, "x-ms-meta-inputsha256": sha,
                    "x-ms-meta-registrationsha256": REGISTRATION, "x-ms-meta-datasetid": guest.DATASET}
        with patch.object(guest, "INPUT_SHA", sha), patch.object(guest, "INPUT_SIZE", len(raw)):
            for key in (None, *expected):
                headers = dict(expected)
                if key:
                    headers[key] = "0" if key == "Content-Length" else "different"
                with self.subTest(key=key), patch.object(guest.transport.AZURE, "open",
                        return_value=Head(headers)) as opened, patch.object(guest.transport, "get_small",
                        return_value=raw) as get:
                    if key:
                        with self.assertRaises(ValueError):
                            guest.read_input(URL, {}, VM, REGISTRATION)
                        get.assert_not_called()
                    else:
                        self.assertEqual(guest.read_input(URL, {}, VM, REGISTRATION), (raw, tag))
                        self.assertEqual(opened.call_args.args[0].method, "HEAD")
                        get.assert_called_once_with(URL, {"If-Match": tag}, len(raw))
            with patch.object(guest.transport.AZURE, "open", return_value=Head(expected)), patch.object(
                    guest.transport, "get_small", return_value=b"changed"):
                with self.assertRaisesRegex(ValueError, "readback"):
                    guest.read_input(URL, {}, VM, REGISTRATION)

    def test_model_container_is_offline_and_mounts_only_expected_sources(self):
        args = guest.command("image", "/modelstore", "/inputs", "/sealed")
        for flag in ("--network=none", "--read-only", "--log-driver=none", "--cap-drop=ALL",
                     "--pull=never", "65534:65534", "PYTHONPATH=/opt/foster70", guest.WORKER):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("image") + 1], "/audit/historical_batch.py")
        self.assertEqual({v for v in args if v.startswith("type=bind,")}, {
            "type=bind,src=/modelstore,dst=/model,readonly", "type=bind,src=/inputs,dst=/audit,readonly",
            "type=bind,src=/sealed,dst=/out"})
        self.assertEqual(set(guest.SOURCES.values()), {"historical_batch.py", "historical_inputs.py",
                         "decision_inputs.py", "decision_batch.py", "decision_protocol.json", "historical_protocol.json"})

    def test_seal_requires_one_native_completion_for_every_distinct_row(self):
        binding, seal = fixture()
        guest.validate_seal(json.dumps(seal).encode(), binding)
        for key in ("run_id", "input_sha256", "runner_sha256", "protocol_sha256", "image", "native_calls"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                guest.validate_seal(json.dumps(dict(seal, **{key: "changed"})).encode(), binding)
        for rows in (seal["rows"][:-1], seal["rows"][:-1] + [seal["rows"][0]],
                     seal["rows"][:-1] + [dict(seal["rows"][-1], native_calls=2)],
                     seal["rows"][:-1] + [dict(seal["rows"][-1], completion_tokens=0)]):
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                guest.validate_seal(json.dumps(dict(seal, rows=rows)).encode(), binding)

    def test_existing_verified_result_skips_staging_and_native_calls(self):
        binding, seal = fixture()
        raw = json.dumps(seal).encode()
        outer = json.dumps(dict(binding, sealed_sha256=guest.transport.sha(raw),
                                sealed_base64=base64.b64encode(raw).decode())).encode()
        with tempfile.TemporaryDirectory() as workspace, patch.object(guest, "HERE", Path(workspace)), patch.object(
                guest.transport, "get_small", return_value=outer), patch.object(guest, "stage") as stage, patch.object(
                guest, "infer") as infer, patch.object(guest.transport, "put_verified") as put:
            guest.process_once(None, None, CLIENT, b"", URL, {}, binding)
            stage.assert_not_called()
            infer.assert_not_called()
            put.assert_not_called()

    def test_saved_native_marker_without_seal_prevents_retry(self):
        binding, _ = fixture()
        with tempfile.TemporaryDirectory() as workspace, patch.object(guest, "HERE", Path(workspace)), patch.object(
                guest.transport, "get_small", side_effect=HTTPError(URL, 404, "missing", {}, None)), patch.object(
                guest, "stage") as stage, patch.object(guest, "infer") as infer:
            folder = Path(workspace) / guest.RUN_ID
            folder.mkdir()
            (folder / "started").touch()
            with self.assertRaisesRegex(RuntimeError, "lacks a seal"):
                guest.process_once(None, None, CLIENT, b"", URL, {}, binding)
            stage.assert_not_called()
            infer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
