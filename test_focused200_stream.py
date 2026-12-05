"""Exercise the focused shard handoff and final reconciliation with fictional invoices."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch

import focused200_inputs as inputs
import focused200_stream as stream
from decision_inputs import canonical, fingerprint
from test_focused200_inputs import SourceFixture, roster_fixture


class Focused200StreamTests(unittest.TestCase):
    def setUp(self):
        self.roster = roster_fixture()
        ids = [r["id"] for r in self.roster]
        pins = patch.multiple(inputs, ROSTER_SHA=fingerprint(self.roster), COHORT=fingerprint(sorted(ids)),
                              ORDER=fingerprint(ids), PDF_ORDER=fingerprint([[r["id"], r["pdf_sha256"]]
                                                                          for r in self.roster]))
        pins.start()
        self.addCleanup(pins.stop)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.inbox = self.root / "inbox"
        self.inbox.mkdir(mode=0o700)
        self.initial = stream.build_initial(canonical(self.roster))
        self.initial_sha = fingerprint(self.initial)
        self.initial_path = self.inbox / "initial.json"
        self.initial_path.write_bytes(canonical(self.initial))

    def publish_piece(self, sequence, parent_sha, shard):
        source = SourceFixture(self.roster, shard=shard)
        piece = stream.build_piece(canonical(source.outer), fingerprint(source.outer), source.read, self.roster,
                                   self.initial_sha, parent_sha, sequence, shard)
        path = self.inbox / f"{sequence:04}.json"
        path.write_bytes(canonical(piece))
        return source, path, fingerprint(piece)

    def test_initial_requires_the_exact_roster_bytes_and_registered_authority(self):
        self.assertEqual(stream.open_initial(self.initial_path, self.initial_sha), (self.initial, self.roster))
        with self.assertRaises(ValueError):
            stream.build_initial(canonical(self.roster[:-1]))
        with self.assertRaises(ValueError):
            stream.open_initial(self.initial_path, fingerprint("different initial commitment"))
        self.initial_path.write_bytes(canonical(self.initial) + b"\n")
        with self.assertRaises(ValueError):
            stream.open_initial(self.initial_path, self.initial_sha)

    def test_complete_shard_yields_only_its_positive_rows_in_organizer_order(self):
        self.assertIsNone(stream.next_piece(self.inbox, 1, self.initial_sha, self.roster, self.initial_sha))
        source, path, expected_sha = self.publish_piece(1, self.initial_sha, 4)
        rows, witnesses, shard, observed_sha = stream.next_piece(
            self.inbox, 1, self.initial_sha, self.roster, self.initial_sha)
        self.assertEqual(rows, source.rows)
        self.assertEqual(witnesses, [r["case_sha256"] for r in source.index["rows"]])
        self.assertEqual((shard, observed_sha), (4, expected_sha))
        self.assertIsNone(stream.next_piece(self.inbox, 2, observed_sha, self.roster, self.initial_sha))
        piece = json.loads(path.read_bytes())
        piece["packet"]["rows"][0]["ledger"]["blacklist_match"] = True
        path.write_bytes(canonical(piece))
        with self.assertRaises(ValueError):
            stream.next_piece(self.inbox, 1, self.initial_sha, self.roster, self.initial_sha)

    def test_sequence_cannot_fork_swap_or_change_registrations(self):
        _, first_path, first_sha = self.publish_piece(1, self.initial_sha, 1)
        second, second_path, second_sha = self.publish_piece(2, first_sha, 6)
        rows, _, shard, digest = stream.next_piece(self.inbox, 2, first_sha, self.roster, self.initial_sha)
        self.assertEqual((rows, shard, digest), (second.rows, 6, second_sha))
        with self.assertRaises(ValueError):
            stream.next_piece(self.inbox, 2, self.initial_sha, self.roster, self.initial_sha)
        with self.assertRaises(ValueError):
            stream.next_piece(self.inbox, 2, first_sha, self.roster, fingerprint("other registration"))
        second_path.write_bytes(first_path.read_bytes())
        with self.assertRaises(ValueError):
            stream.next_piece(self.inbox, 2, first_sha, self.roster, self.initial_sha)

    def test_final_release_requires_marker_and_matches_the_full_nonstreaming_packet(self):
        source = SourceFixture(self.roster)
        export = self.root / "export"
        for folder in (export, export / "roster", export / "full", export / "objects"):
            folder.mkdir(mode=0o700)
        outer_raw = canonical(source.outer)
        outer_sha = fingerprint(source.outer)
        (export / "roster" / "test.json").write_bytes(canonical(self.roster))
        (export / "full" / "manifest.json").write_bytes(outer_raw)
        for digest, value in source.objects.items():
            (export / "objects" / digest).write_bytes(value)
        self.assertIsNone(stream.full_ready(self.inbox, self.initial_sha))
        expected_packet, expected_binding = inputs.build_final(outer_raw, outer_sha, source.read, canonical(self.roster))
        marker = stream.publish_final(export, self.inbox, outer_sha, self.initial_sha)
        packet, binding, binding_sha, witnesses = stream.full_ready(self.inbox, self.initial_sha)
        self.assertEqual((packet, binding, binding_sha), (expected_packet, expected_binding, fingerprint(expected_binding)))
        self.assertEqual(witnesses, [r["case_sha256"] for r in source.index["rows"]])
        with self.assertRaises(ValueError):
            stream.full_ready(self.inbox, fingerprint("other registration"))
        marker_path = self.inbox / "final.json"
        marker_path.write_bytes(canonical({**marker, "case_sha256": list(reversed(witnesses))}))
        with self.assertRaises(ValueError):
            stream.full_ready(self.inbox, self.initial_sha)
        marker_path.write_bytes(canonical(marker))
        with (self.inbox / "input.json").open("ab") as handle:
            handle.write(b"\n")
        with self.assertRaises(ValueError):
            stream.full_ready(self.inbox, self.initial_sha)


if __name__ == "__main__":
    unittest.main()
