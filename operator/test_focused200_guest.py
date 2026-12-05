"""Exercise the focused 200-invoice guest offline with synthetic data and mocked Azure I/O."""

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import decision_guest as transport
import focused200_guest as guest


CLIENT = "22a31d1e-c786-41bb-81fe-30eb16948b62"
VM = "02037702-441d-4835-96a3-d492ed8b0124"
RUN = "6e5e80c1-b753-4875-909e-bea168740a35"
INPUT = b'{"synthetic":"projected packet"}'
DESCRIPTOR = b'{"synthetic":"source binding"}'
REGISTRATION = sha256(b"fictional registration").hexdigest()
IMAGE = "fictional-registry/fixture@sha256:" + "4" * 64
ETAG = '"0xF1C7"'


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class HeaderResponse(io.BytesIO):
    def __init__(self, headers, raw=b"", status=200):
        super().__init__(raw)
        self.status = status
        self.headers = headers


def metadata(kind):
    return {"runid": RUN, "vmid": VM, "datasetid": "focused200", "registrationsha256": REGISTRATION,
            "inputsha256": digest(INPUT), "bindingsha256": digest(DESCRIPTOR), "kind": kind}


def response_headers(raw, meta):
    return {"ETag": ETAG, "Content-Length": str(len(raw)),
            **{"x-ms-meta-" + key: value for key, value in meta.items()}}


def synthetic_seal():
    rows = []
    for index in range(200):
        ref = digest(("fixture-" + str(index)).encode())
        forecast = {"id": f"doc-{index:012x}", "pdf_sha256": ref, "extraction_sha256": ref,
                    "flags_sha256": ref, "prompt_sha256": ref, "input_ids_sha256": ref,
                    "prompt_tokens": 300, "completion_tokens": 1, "native_calls": 1,
                    "native_answer": "N", "generated_token_id": 1078, "disposition": "not_pay",
                    "generation_s": 1.0}
        rows.append(dict(forecast, forecast_sha256=digest(canonical(forecast))))
    software = {key: digest(("synthetic-" + key).encode()) for key in
                ("runner_sha256", "protocol_sha256", "inputs_source_sha256", "focused200_protocol_sha256",
                 "shared_runner_sha256", "shared_inputs_sha256", "stream_source_sha256")}
    binding = {"vm_id": VM, "run_id": RUN, "dataset_id": "focused200", "input_sha256": digest(INPUT),
               "binding_sha256": digest(DESCRIPTOR), "image": IMAGE, "registration_sha256": REGISTRATION, **software}
    seal = {key: binding[key] for key in ("run_id", "input_sha256", "binding_sha256", "runner_sha256",
                                          "protocol_sha256", "image")}
    seal.update(schema=1, scope="focused_competition_test_200", row_count=200, threads=24, profile="cpu-bf16",
                answer_token_ids={"N": 1078, "Y": 1089}, native_calls=200, training=False, rows=rows,
                native_runner_sha256=software["shared_runner_sha256"], vm_id_sha256=digest(canonical(VM)))
    return binding, seal


@contextmanager
def guest_state():
    """Give the fictional run folder the root-owned stat result seen inside its VM."""
    with tempfile.TemporaryDirectory() as work:
        state = Path(work).resolve()
        folder = state / RUN
        actual_stat = Path.stat

        def stat_in_guest(path, *args, **kw):
            info = actual_stat(path, *args, **kw)
            if path != folder:
                return info
            values = list(info)
            values[stat.ST_UID] = 0
            return os.stat_result(values)

        with patch.object(guest, "STATE", state), patch.object(Path, "stat", stat_in_guest):
            yield folder


class FocusedGuestTests(unittest.TestCase):
    def test_only_registered_run_and_canonical_digests_can_reach_guest(self):
        args = [CLIENT, RUN, digest(INPUT), digest(DESCRIPTOR), REGISTRATION]
        self.assertEqual(guest.RUN_ID, RUN)
        self.assertEqual(guest.DATASET, "focused200")
        guest.validate_identifiers(*args)
        for index, invalid in ((0, "../../identity"), (1, VM), (2, "a" * 63),
                               (3, "X" * 64), (4, "0" * 63 + "/")):
            values = args.copy()
            values[index] = invalid
            with self.subTest(field=index), self.assertRaises(ValueError):
                guest.validate_identifiers(*values)

    def test_forty_minute_guest_arms_absolute_timer_for_both_campaign_containers(self):
        # Forty minutes is within this run's T46 deadline and exceeds the historical T33 limit.
        now = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
        stop = now + timedelta(minutes=40, microseconds=680000)
        with patch.object(guest, "datetime", wraps=datetime) as clock, patch.object(guest.subprocess, "run") as invoke:
            clock.now.return_value = now
            cutoff = guest.arm_deadline(stop.isoformat())
            self.assertEqual(cutoff, datetime(2026, 12, 5, 10, 39, 55, tzinfo=timezone.utc))
            commands = [call.args[0] for call in invoke.call_args_list]
            timer = next(args for args in commands if args[0].endswith("systemd-run"))
            self.assertIn("--on-calendar=2026-12-05 10:39:55 UTC", timer)
            self.assertIn("--timer-property=AccuracySec=1ms", timer)
            self.assertIn("foster70-focused200", timer[-1])
            self.assertIn("foster70-stage", timer[-1])
            self.assertIn("KILL", timer[-1])
            self.assertTrue(any("is-active" in args for args in commands))

    def test_expired_naive_and_over_budget_deadlines_cannot_schedule_generation(self):
        now = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
        stamps = [(now + timedelta(seconds=3)).isoformat(), (now + timedelta(minutes=47)).isoformat(),
                  (now - timedelta(minutes=2)).isoformat(), "2026-12-05T10:41:00"]
        with patch.object(guest, "datetime", wraps=datetime) as clock, patch.object(guest.subprocess, "run") as invoke:
            clock.now.return_value = now
            for stamp in stamps:
                with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                    guest.arm_deadline(stamp)
            invoke.assert_not_called()

    def test_recovered_timer_must_have_its_original_live_and_saved_utc_deadline(self):
        now = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
        stop = now + timedelta(minutes=35, microseconds=270000)
        cutoff = datetime(2026, 12, 5, 10, 34, 55, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp, patch.object(guest, "datetime", wraps=datetime) as clock:
            clock.now.return_value = now
            marker = Path(tmp) / "absolute-cutoff"
            marker.write_bytes(cutoff.isoformat().encode())
            for actual in ("Sat 2026-12-05 10:34:55 UTC", "Sat 2026-12-05 10:34:56 UTC"):
                with self.subTest(actual=actual), patch.object(guest.subprocess, "run") as active, patch.object(
                        guest.subprocess, "check_output", return_value=actual + "\n") as inspect:
                    active.return_value.returncode = 0
                    if actual.endswith("55 UTC"):
                        self.assertEqual(guest.arm_deadline(stop.isoformat(), marker), cutoff)
                    else:
                        with self.assertRaisesRegex(ValueError, "Live guest timer"):
                            guest.arm_deadline(stop.isoformat(), marker)
                    active.assert_called_once_with(["systemctl", "is-active", "--quiet", guest.TIMER + ".timer"], timeout=5)
                    self.assertIn("NextElapseUSecRealtime", inspect.call_args.args[0])
                    self.assertEqual(inspect.call_args.kwargs["env"]["TZ"], "UTC")
            marker.write_bytes((cutoff - timedelta(seconds=1)).isoformat().encode())
            with patch.object(guest.subprocess, "run") as active, self.assertRaisesRegex(ValueError, "Previously armed"):
                try:
                    guest.arm_deadline(stop.isoformat(), marker)
                finally:
                    active.assert_not_called()

    def test_each_private_object_uses_its_own_metadata_digest_and_conditional_get(self):
        for kind, raw in (("binding", DESCRIPTOR), ("input", INPUT)):
            url = transport.CONTAINER + "/synthetic/" + kind + ".json"
            meta = metadata(kind)
            headers = response_headers(raw, meta)
            with self.subTest(kind=kind), patch.object(transport.AZURE, "open", side_effect=[
                    HeaderResponse(headers), HeaderResponse(headers, raw)]) as opened:
                self.assertEqual(guest.checked_blob(url, {}, digest(raw), len(raw), meta), (raw, ETAG))
                head, body = [call.args[0] for call in opened.call_args_list]
                self.assertEqual((head.get_method(), body.get_method()), ("HEAD", "GET"))
                self.assertEqual((head.full_url, body.full_url), (url, url))
                self.assertEqual(body.get_header("If-match"), ETAG)

    def test_private_object_fails_closed_on_wrong_metadata_size_etag_or_bytes(self):
        url = transport.CONTAINER + "/synthetic/input.json"
        meta = metadata("input")
        headers = response_headers(INPUT, meta)
        changed = [(key, "wrong") for key in headers if key.startswith("x-ms-meta-")]
        changed += [("Content-Length", "0"), ("Content-Length", str(len(INPUT) + 1)), ("ETag", 'W/"0x1"')]
        for key, value in changed:
            with self.subTest(key=key, value=value), patch.object(transport.AZURE, "open", return_value=
                    HeaderResponse(dict(headers, **{key: value}))) as opened:
                with self.assertRaises(ValueError):
                    guest.checked_blob(url, {}, digest(INPUT), len(INPUT), meta)
                self.assertEqual(opened.call_count, 1)
        for raw in (b"x" * len(INPUT), INPUT[:-1]):
            with self.subTest(length=len(raw)), patch.object(transport.AZURE, "open", side_effect=[
                    HeaderResponse(headers), HeaderResponse(headers, raw)]), self.assertRaises(ValueError):
                guest.checked_blob(url, {}, digest(INPUT), len(INPUT), meta)

    def test_transient_head_and_get_retry_the_original_conditional_request(self):
        url = transport.CONTAINER + "/synthetic/input.json"
        meta = metadata("input")
        headers = response_headers(INPUT, meta)
        throttled = HTTPError(url, 429, "limited", {}, None)
        unavailable = HTTPError(url, 503, "unavailable", {}, None)
        with patch.object(guest.time, "sleep") as sleep, patch.object(transport.AZURE, "open", side_effect=[
                throttled, HeaderResponse(headers), unavailable, HeaderResponse(headers, INPUT)]) as opened:
            self.assertEqual(guest.checked_blob(url, {}, digest(INPUT), len(INPUT), meta), (INPUT, ETAG))
            head, head_retry, get, get_retry = [call.args[0] for call in opened.call_args_list]
            self.assertIs(head_retry, head)
            self.assertIs(get_retry, get)
            self.assertEqual((head.get_method(), get.get_method(), get.get_header("If-match")), ("HEAD", "GET", ETAG))
            self.assertEqual(sleep.call_count, 2)
        with patch.object(transport.AZURE, "open", side_effect=[
                HeaderResponse(headers), HeaderResponse(dict(headers, ETag='"0xA301"'), INPUT)]):
            with self.assertRaisesRegex(ValueError, "changed conditional read"):
                guest.checked_blob(url, {}, digest(INPUT), len(INPUT), meta)

    def test_missing_object_propagates_immediately_and_persistent_throttle_expires(self):
        url = transport.CONTAINER + "/synthetic/pending.json"
        missing = HTTPError(url, 404, "missing", {}, None)
        with patch.object(guest.time, "sleep") as sleep, patch.object(
                transport.AZURE, "open", side_effect=missing) as opened:
            with self.assertRaises(HTTPError) as seen:
                guest.blob_version(url, {}, 128, timeout_s=2.5)
            self.assertEqual(seen.exception.code, 404)
            self.assertEqual(opened.call_count, 1)
            sleep.assert_not_called()
        clock = [0.0]

        def advance(seconds):
            clock[0] += seconds

        with patch.object(guest.time, "monotonic", side_effect=lambda: clock[0]), patch.object(
                guest.time, "sleep", side_effect=advance), patch.object(transport.AZURE, "open",
                side_effect=HTTPError(url, 429, "limited", {}, None)) as opened:
            with self.assertRaises(TimeoutError):
                guest.blob_version(url, {}, 128, timeout_s=2.5)
            self.assertEqual(clock[0], 2.5)
            self.assertEqual([call.kwargs["timeout"] for call in opened.call_args_list], [2.5, 1.5])

    def test_stream_start_checks_all_initial_metadata_and_digest_before_staging(self):
        raw = b"fictional roster"
        initial_sha = digest(raw)
        meta = {"runid": RUN, "vmid": VM, "datasetid": "focused200", "registrationsha256": REGISTRATION,
                "kind": "initial", "initialsha256": initial_sha, "bodysha256": initial_sha}
        expected = response_headers(raw, meta)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name in guest.SOURCE_FILES.values():
                (directory / name).write_bytes(b"fictional source")
            with patch.object(guest, "HERE", directory), patch.object(guest, "REMOTE", directory), patch.object(
                    guest.os, "geteuid", return_value=0), patch.object(guest.os, "umask"), patch.dict(sys.modules, {
                    "guest": SimpleNamespace(IMAGE=IMAGE), "infra_guest": SimpleNamespace(PREFIX="fixture")}), patch.object(
                    guest.historical, "instance_id", return_value=VM), patch.object(guest, "auth_headers",
                    return_value={}), patch.object(transport, "check_exchange"), patch.object(guest, "run_guest_once") as run:
                argv = ("stream", CLIENT, RUN, initial_sha, REGISTRATION, "2026-12-05T10:30:00+00:00")
                with patch.object(transport.AZURE, "open", side_effect=[
                        HeaderResponse(expected), HeaderResponse(expected, raw)]):
                    guest.main(*argv)
                self.assertEqual(run.call_args.kwargs["initial"], (raw, ETAG, meta))
                run.reset_mock()
                for key in (*meta, "extra"):
                    with self.subTest(key=key), patch.object(transport.AZURE, "open",
                            return_value=HeaderResponse(dict(expected, **{"x-ms-meta-" + key: "different"}))) as opened:
                        with self.assertRaises(ValueError):
                            guest.main(*argv)
                        self.assertEqual(opened.call_count, 1)
                with patch.object(transport.AZURE, "open", side_effect=[
                        HeaderResponse(expected), HeaderResponse(expected, b"x" * len(raw))]):
                    with self.assertRaises(ValueError):
                        guest.main(*argv)
                run.assert_not_called()

    def test_model_sees_readonly_input_and_snapshot_and_private_output_journal(self):
        args = guest.docker_command(IMAGE, Path("/snapshot"), Path("/blinded"), Path("/private"), VM, digest(DESCRIPTOR))
        for flag in ("--network=none", "--read-only", "--log-driver=none", "--cap-drop=ALL",
                     "--pull=never", "65534:65534", "PYTHONPATH=/opt/foster70", "foster70-focused200"):
            self.assertIn(flag, args)
        mounts = {item for item in args if item.startswith("type=bind,")}
        self.assertEqual(mounts, {"type=bind,src=/snapshot,dst=/model,readonly",
                                  "type=bind,src=/blinded,dst=/audit,readonly",
                                  "type=bind,src=/private,dst=/out"})
        self.assertIn("FOSTER_AZURE_VM_ID=" + VM, args)
        native = args[args.index(IMAGE) + 1:]
        self.assertEqual(native[0], "/audit/focused200_batch.py")
        self.assertEqual(dict(zip(native[1::2], native[2::2], strict=True)), {
            "--input": "/audit/input.json", "--binding": "/audit/binding.json",
            "--binding-sha256": digest(DESCRIPTOR), "--output": "/out/sealed.json",
            "--journal": "/out/journal", "--snapshot": "/model", "--protocol": "/audit/decision_protocol.json",
            "--threads": "24"})
        self.assertFalse(any("AZURE_CLIENT_ID" in arg or "TOKEN=" in arg for arg in args))
        self.assertEqual(set(guest.SOURCE_FILES.values()), {"focused200_batch.py", "focused200_inputs.py",
                         "focused200_protocol.json", "decision_batch.py", "decision_inputs.py", "decision_protocol.json",
                         "focused200_stream.py"})

    def test_streaming_container_receives_only_registered_paths_digest_vm_and_expiry(self):
        expiry = "2026-12-05T10:39:55+00:00"
        initial = digest(b"fictional initial roster")
        args = guest.docker_command(IMAGE, Path("/snapshot"), Path("/blinded"), Path("/private"), VM, initial,
                                    stream=expiry)
        self.assertIn("--network=none", args)
        self.assertIn("--log-driver=none", args)
        self.assertIn("type=bind,src=/blinded,dst=/audit,readonly", args)
        native = args[args.index(IMAGE) + 1:]
        self.assertEqual(native[0], "/audit/focused200_batch.py")
        self.assertEqual(dict(zip(native[1::2], native[2::2], strict=True)), {
            "--initial": "/audit/initial.json", "--initial-sha256": initial, "--inbox": "/audit/inbox",
            "--expires-utc": expiry, "--snapshot": "/model", "--protocol": "/audit/decision_protocol.json",
            "--threads": "24", "--output": "/out/sealed.json", "--journal": "/out/journal"})
        environ = [args[index+1] for index, arg in enumerate(args) if arg == "--env"]
        self.assertEqual(set(environ), {"FOSTER_AZURE_VM_ID=" + VM, "PYTHONPATH=/opt/foster70",
            "HF_ENABLE_PARALLEL_LOADING=false", "TOKENIZERS_PARALLELISM=false", "OMP_NUM_THREADS=24", "MKL_NUM_THREADS=24"})

    def test_complete_seal_binds_all_forecasts_to_one_run_and_vm(self):
        binding, seal = synthetic_seal()
        guest.check_seal(canonical(seal), binding)
        for key, value in (("run_id", VM), ("input_sha256", "a" * 64), ("binding_sha256", "b" * 64),
                           ("vm_id_sha256", digest(VM.encode())), ("native_calls", 199), ("row_count", 200.0)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                guest.check_seal(canonical(dict(seal, **{key: value})), binding)

    def test_seal_excludes_partial_duplicate_and_inexact_row_counters(self):
        binding, seal = synthetic_seal()
        rows = seal["rows"]
        alternatives = {"partial": rows[:-1], "duplicate": rows[:-1] + [rows[0]]}
        for key, value in (("native_calls", True), ("completion_tokens", 1.0), ("native_calls", 2),
                           ("id", "different-id")):
            record = {field: val for field, val in rows[-1].items() if field != "forecast_sha256"}
            record[key] = value
            alternatives[f"{key}={value}"] = rows[:-1] + [dict(record, forecast_sha256=digest(canonical(record)))]
        for name, changed in alternatives.items():
            with self.subTest(fault=name), self.assertRaises(ValueError):
                guest.check_seal(canonical(dict(seal, rows=changed)), binding)
        changed = dict(rows[-1], generation_s=0.5)
        with self.assertRaises(ValueError):
            guest.check_seal(canonical(dict(seal, rows=rows[:-1] + [changed])), binding)

    def test_expiration_after_staging_never_calls_model(self):
        expired = datetime.now(timezone.utc) - timedelta(microseconds=1)
        with patch.object(guest.subprocess, "run") as docker, self.assertRaisesRegex(ValueError, "generation time"):
            try:
                guest.run_model(["docker", "fictional command"], expired)
            finally:
                docker.assert_not_called()

    def test_conditional_result_readback_rejects_another_existing_seal(self):
        url = transport.CONTAINER + "/synthetic/result.json"
        expected = b"fictional seal"
        headers = {"Content-Length": str(len(expected)), "ETag": ETAG}
        conflict = HTTPError(url, 412, "exists", {}, None)
        for remote in (expected, b"x" * len(expected)):
            with self.subTest(matching=(remote == expected)), patch.object(transport.AZURE, "open", side_effect=[
                    conflict, HeaderResponse(headers), HeaderResponse(headers, remote)]) as opened:
                if remote == expected:
                    guest.put_result(url, {}, expected)
                else:
                    with self.assertRaises(ValueError):
                        guest.put_result(url, {}, expected)
                put, head, body = [call.args[0] for call in opened.call_args_list]
                self.assertEqual([req.get_method() for req in (put, head, body)], ["PUT", "HEAD", "GET"])
                self.assertEqual(put.get_header("If-none-match"), "*")
                self.assertEqual(body.get_header("If-match"), ETAG)

    def test_same_vm_cached_and_remote_seals_skip_all_native_work(self):
        fields, seal = synthetic_seal()
        raw = canonical(seal)
        envelope = canonical(dict(fields, sealed_base64=base64.b64encode(raw).decode("ascii"), sealed_sha256=digest(raw)))
        missing = HTTPError(guest.PREFIX + "result.json", 404, "missing", {}, None)
        with guest_state() as folder, patch.object(guest, "auth_headers", return_value={}), patch.object(
                guest, "blob_version", side_effect=missing) as get, patch.object(guest, "make_result",
                return_value=envelope) as model, patch.object(guest, "put_result") as put:
            guest.run_guest_once(None, None, CLIENT, fields, {})
            self.assertEqual((folder / "result.json").read_bytes(), envelope)
            self.assertEqual(json.loads((folder / "guest-identity.json").read_bytes()), fields)
            # Recovery after a lost write acknowledgment republishes the original persisted seal.
            guest.run_guest_once(None, None, CLIENT, fields, {})
            self.assertEqual(put.call_count, 2)
            self.assertEqual(put.call_args.args[-1], envelope)
            get.side_effect = None
            get.return_value = envelope, ETAG, {}
            guest.run_guest_once(None, None, CLIENT, fields, {})
            model.assert_called_once()
            self.assertEqual(put.call_count, 2)
            prior_reads = get.call_count
            with self.assertRaises(ValueError):
                guest.run_guest_once(None, None, CLIENT, dict(fields, vm_id=CLIENT), {})
            self.assertEqual(get.call_count, prior_reads)

    def test_wrong_vm_and_corrupt_remote_result_stop_before_any_native_call(self):
        fields, seal = synthetic_seal()
        raw = canonical(seal)
        valid = dict(fields, sealed_base64=base64.b64encode(raw).decode("ascii"), sealed_sha256=digest(raw))
        for corrupt in (dict(valid, vm_id=CLIENT), dict(valid, sealed_sha256=digest(b"changed")),
                        dict(valid, sealed_base64=base64.b64encode(b"replacement").decode("ascii"))):
            with self.subTest(corruption=[key for key in valid if valid[key] != corrupt[key]]), guest_state(), patch.object(
                    guest, "auth_headers", return_value={}), patch.object(guest, "blob_version",
                    return_value=(canonical(corrupt), ETAG, {})), patch.object(guest, "make_result") as model, patch.object(
                    guest, "put_result") as put:
                with self.assertRaises(ValueError):
                    guest.run_guest_once(None, None, CLIENT, fields, {})
                model.assert_not_called()
                put.assert_not_called()


if __name__ == "__main__":
    unittest.main()
