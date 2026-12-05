"""Exercise the guest relay with fictional source shards, an injected clock and an in-memory Blob store."""

from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from decision_inputs import canonical, fingerprint
import focused200_inputs as inputs
import focused200_relay as relay
import focused200_stream as stream
from test_focused200_inputs import SourceFixture, roster_fixture


VM = "02037702-441d-4835-96a3-d492ed8b0124"
FIRST, SECOND, FINAL = "stream/0001.json", "stream/0002.json", "stream/final.json"


class RelayTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.inbox = Path(directory.name).resolve() / "inbox"
        self.inbox.mkdir()
        self.versions = self.inbox.parent / "first-versions"
        self.objects, self.events = {}, []
        self.seconds = 41.0
        self.roster = roster_fixture()
        order = inputs.row_order(self.roster)
        pins = patch.multiple(inputs, ROSTER_SHA=fingerprint(self.roster), COHORT=order["cohort_sha256"],
                              ORDER=order["order_sha256"], PDF_ORDER=order["pdf_order_sha256"])
        pins.start()
        self.addCleanup(pins.stop)
        initial = stream.build_initial(canonical(self.roster))
        self.initial_sha = fingerprint(initial)
        self.binding = dict(run_id=inputs.RUN_ID, dataset_id="focused200", vm_id=VM,
                            registration_sha256=fingerprint("synthetic registration"), initial_sha256=self.initial_sha)
        self.common = dict(runid=inputs.RUN_ID, datasetid="focused200", vmid=VM,
                           registrationsha256=self.binding["registration_sha256"])
        self.initial = self.streaming("initial", initial, 1)
        previous = self.initial_sha
        for sequence, shard in ((1, 9), (2, 3)):
            source = SourceFixture(self.roster, shard=shard)
            piece = stream.build_piece(canonical(source.outer), fingerprint(source.outer), source.read, self.roster,
                                       self.initial_sha, previous, sequence, shard)
            kind = f"chunk{sequence:04d}"
            self.objects[f"stream/{sequence:04d}.json"] = self.streaming(kind, piece, sequence + 1)
            previous = fingerprint(piece)
        full = SourceFixture(self.roster)
        packet, binding = inputs.build_final(canonical(full.outer), fingerprint(full.outer), full.read,
                                             canonical(self.roster))
        self.marker = dict(schema=1, run_id=inputs.RUN_ID, initial_sha256=self.initial_sha,
                           input_sha256=fingerprint(packet), binding_sha256=fingerprint(binding),
                           case_sha256=[w["case_sha256"] for w in full.index["rows"]])
        self.objects[FINAL] = self.streaming("final", self.marker, 4)
        for kind, body, number in (("input", packet, 5), ("binding", binding, 6)):
            meta = dict(self.common, inputsha256=self.marker["input_sha256"], bindingsha256=self.marker["binding_sha256"],
                        kind=kind)
            self.objects[kind + ".json"] = (canonical(body), f'"0x{number:X}"', meta)

    def streaming(self, kind, body, number):
        raw = canonical(body)
        return raw, f'"0x{number:X}"', dict(self.common, kind=kind, initialsha256=self.initial_sha,
                                           bodysha256=sha256(raw).hexdigest())

    def fetch(self, key, *, max_bytes, expected_etag, timeout_s):
        self.events.append((key, expected_etag, timeout_s))
        self.assertGreater(timeout_s, 0)
        self.assertLessEqual(timeout_s, self.seconds)
        self.assertGreater(max_bytes, 0)
        if key not in self.objects:
            raise FileNotFoundError(key)
        return self.objects[key]

    def sleep(self, duration):
        self.assertGreater(duration, 0)
        self.assertLessEqual(duration, self.seconds)
        self.seconds -= duration

    def transfer(self, fetch=None):
        return relay.relay_packets(self.inbox, binding=self.binding, initial=self.initial, versions=self.versions,
                                   fetch=fetch or self.fetch, remaining=lambda: self.seconds, sleep=self.sleep)

    def test_original_versions_and_final_marker_are_published_in_source_order(self):
        snapshots = []

        def fetch(key, **kwargs):
            snapshots.append((key, {p.name for p in self.inbox.iterdir()}))
            return self.fetch(key, **kwargs)

        result = self.transfer(fetch)
        self.assertTrue(all("final.json" not in view for _, view in snapshots))
        self.assertIn((SECOND, {"0001.json"}), snapshots)
        self.assertEqual({p.name for p in self.inbox.iterdir()},
                         {"0001.json", "0002.json", "input.json", "binding.json", "final.json"})
        self.assertEqual(result["initial_etag"], self.initial[1])
        self.assertFalse(any(key == "initial.json" for key, _, _ in self.events))
        expected = []
        for key in (FIRST, SECOND, FINAL):
            raw, etag, meta = self.objects[key]
            self.assertEqual((self.inbox / key.rsplit("/", 1)[1]).read_bytes(), raw)
            expected.append(dict(kind=meta["kind"], body_sha256=sha256(raw).hexdigest(), etag=etag))
        self.assertEqual(result["prefix_receipts"], expected)
        for kind in ("input", "binding"):
            raw, etag, _ = self.objects[kind + ".json"]
            self.assertEqual(result[kind + "_etag"], etag)
            self.assertEqual(result[kind + "_sha256"], sha256(raw).hexdigest())
            self.assertEqual((self.inbox / (kind + ".json")).read_bytes(), raw)

    def test_chunk_visible_immediately_after_first_404_is_included_before_final(self):
        second = self.objects.pop(SECOND)

        def fetch(key, **kwargs):
            observed = self.fetch(key, **kwargs)
            if key == FINAL:
                self.objects[SECOND] = second
            return observed

        result = self.transfer(fetch)
        self.assertEqual([r["kind"] for r in result["prefix_receipts"]], ["chunk0001", "chunk0002", "final"])
        self.assertEqual((self.inbox / "0002.json").read_bytes(), second[0])

    def test_weak_initial_etag_or_foreign_origin_rejects_before_fetch(self):
        raw, etag, meta = self.initial
        for invalid in ((raw, 'W/"0x1"', meta), (raw, etag, dict(meta, vmid="other")),
                        (raw, etag, dict(meta, registrationsha256="0" * 64)),
                        (raw, etag, dict(meta, datasetid="other")), (raw, etag, dict(meta, unexpected="extra"))):
            self.initial = invalid
            with self.subTest(meta=invalid[2], etag=invalid[1]), self.assertRaises(ValueError):
                self.transfer()
            self.assertFalse(self.events)

    def test_rehashed_second_packet_with_different_predecessor_is_never_published(self):
        body = json.loads(self.objects[SECOND][0])
        body["previous_sha256"] = fingerprint("different parent")
        self.objects[SECOND] = self.streaming("chunk0002", body, 3)
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertEqual((self.inbox / "0001.json").read_bytes(), self.objects[FIRST][0])
        self.assertFalse((self.inbox / "0002.json").exists())
        self.assertFalse((self.inbox / "final.json").exists())

    def test_changed_body_fails_even_with_valid_strong_etag(self):
        raw, etag, meta = self.objects[FIRST]
        self.objects[FIRST] = raw + b" ", etag, meta
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertFalse((self.inbox / "0001.json").exists())

    def test_rewritten_terminal_case_cannot_release_the_ordinary_pair(self):
        source = json.loads(self.objects[FIRST][0])
        slot = source["index"]["rows"][0]["split_ordinal"]
        self.marker["case_sha256"][slot] = fingerprint("another fictional case")
        self.objects[FINAL] = self.streaming("final", self.marker, 4)
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertFalse((self.inbox / "final.json").exists())
        self.assertFalse(any(key in ("input.json", "binding.json") for key, _, _ in self.events))

    def test_final_pair_bytes_must_match_both_original_commitments(self):
        _, etag, meta = self.objects["binding.json"]
        self.objects["binding.json"] = b"{}", etag, meta
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertFalse((self.inbox / "final.json").exists())

    def test_access_denied_propagates_while_only_missing_objects_are_retried(self):
        def denied(*args, **kwargs):
            raise PermissionError("403")

        with self.assertRaises(PermissionError):
            self.transfer(denied)
        self.assertEqual(self.seconds, 41)
        self.objects.clear()
        self.seconds = 7.0
        with self.assertRaises(TimeoutError):
            self.transfer()
        self.assertEqual(self.seconds, 0)
        self.assertGreater(len(self.events), 2)
        self.assertFalse((self.inbox / "final.json").exists())

    def test_recovery_pins_original_etag_even_if_object_has_same_bytes(self):
        def stop_after_first(key, **kwargs):
            if key == SECOND:
                raise PermissionError("interrupted")
            return self.fetch(key, **kwargs)

        with self.assertRaises(PermissionError):
            self.transfer(stop_after_first)
        raw, old_etag, meta = self.objects[FIRST]
        self.objects[FIRST] = raw, '"0xA1"', meta
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertIn((FIRST, old_etag), [(key, expected) for key, expected, _ in self.events])
        self.assertEqual((self.inbox / "0001.json").read_bytes(), raw)
        self.assertFalse((self.inbox / "final.json").exists())

    def test_preexisting_conflicting_inbox_file_is_preserved(self):
        target = self.inbox / "0001.json"
        target.write_bytes(b"existing synthetic bytes")
        with self.assertRaises(ValueError):
            self.transfer()
        self.assertEqual(target.read_bytes(), b"existing synthetic bytes")
        self.assertFalse((self.inbox / "final.json").exists())


if __name__ == "__main__":
    unittest.main()
