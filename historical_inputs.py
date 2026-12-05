"""Reproduce the registered 24-row input from the frozen focused-extraction ledger witnesses."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile

from decision_inputs import (
    LEDGER, MAX_PACKET_BYTES, canonical, checked_packet, exact_keys, fingerprint, require,
    validate_extraction, validate_ledger,
)


FOCUSED = "92e0032b140bfd18c1f1feee74c7b0c843a6c335c7a3971646c7c367a8bd3b51"
BASELINE = "f1db173ab15ff81f598be1b536ae1fc2b7005d9d41cacb3d4e00307f5f10406d"
COHORT = "964dca5d061fab87bf764e9b911756955ac99b5d2a1317180a798df054175bc7"
ORDER = "047aaa6e85f9f9dabeabb5f22d09972d6df464b39ba4d69efe82dd481a7b6b18"
INPUT_SHA = "e30e9d1ff93666492c6ef1dbdc52bbabd93229031d02ff61fae98ae45d4b0a92"
RUN_ID = "fa366b70-c913-40b7-8fe0-dccb81579bd8"
WITNESS_FIELDS = {"id", "ordinal", "pdf_sha256", "checkpoint_sha256", "etag", "shard",
                  "source_checkpoint_sha256", "split"}
CHECKPOINT_BINDINGS = ("image", "ledger_sha256", "manifest_sha256", "model", "phase", "plan_sha256",
                       "revision", "runtime_source_sha256", "snapshot_manifest_sha256", "version",
                       "worker_sha256")


def baseline_witnesses(raw, focused_rows):
    require(len(raw) <= MAX_PACKET_BYTES and sha256(raw).hexdigest() == BASELINE,
            "Unexpected original freeze bytes")
    baseline = json.loads(raw)
    require(canonical(baseline) + b"\n" == raw, "Unexpected original freeze serialization")
    originals = baseline["blind_baseline"]["rows"]
    require(len(originals) == len(focused_rows) == 24, "Unexpected original witness count")
    for original, focused in zip(originals, focused_rows, strict=True):
        require(all(original[k] == focused[k] for k in ("ordinal", "id", "pdf_sha256"))
                and original["checkpoint_sha256"] == focused["source_checkpoint_sha256"],
                "Original and focused witness provenance differ")


def blind_row(witness, raw, focused):
    checkpoint = checked_packet(raw, witness["checkpoint_sha256"])
    require(all(checkpoint[k] == focused[k] for k in CHECKPOINT_BINDINGS)
            and checkpoint["shard"] == witness["shard"], "Focused checkpoint provenance differs")
    document = checkpoint["document"]
    require(document["status"] == "accepted" and document["split"] == witness["split"] == "train"
            and all(document[k] == witness[k] for k in ("id", "source_checkpoint_sha256", "pdf_sha256")),
            "Focused checkpoint refers to a different PDF or source prediction")
    extraction, ledger = document["extraction"], checkpoint["lookup"]
    validate_extraction(extraction)
    validate_ledger(ledger)
    require(fingerprint(ledger) == document["flags_sha256"], "Focused issue-date ledger checks differ")
    return {"id": witness["id"], "pdf_sha256": witness["pdf_sha256"], "flags_sha256": fingerprint(ledger),
            "extraction_sha256": fingerprint(extraction), "extraction": extraction, "ledger": ledger}


def project(focused_raw, row_loader, baseline_raw=None):
    focused = checked_packet(focused_raw, FOCUSED)
    require(focused["phase"] == "panel" and focused["version"] == 1
            and focused["frozen_baseline_sha256"] == BASELINE and focused["ledger_sha256"] == LEDGER,
            "Unexpected focused extraction or issue-date ledger release")
    witnesses = focused["rows"]
    require(type(witnesses) is list and len(witnesses) == 24, "Expected the frozen 24 focused rows")
    for ordinal, witness in enumerate(witnesses):
        require(exact_keys(witness, WITNESS_FIELDS) and witness["ordinal"] == ordinal
                and witness["split"] == "train" and re.fullmatch(r"doc-[0-9a-f]{12}", witness["id"])
                and all(re.fullmatch(r"[0-9a-f]{64}", witness[k]) for k in
                        ("checkpoint_sha256", "source_checkpoint_sha256", "pdf_sha256")),
                "Unexpected historical row witness")
    ids = [w["id"] for w in witnesses]
    require(len(set(ids)) == 24 and fingerprint(ids) == ORDER and fingerprint(sorted(ids)) == COHORT,
            "Changed historical cohort membership or order")
    if baseline_raw is not None:
        baseline_witnesses(baseline_raw, witnesses)
    rows = [blind_row(witness, row_loader(witness), focused) for witness in witnesses]
    packet = {"schema": 1, "source_predictions_sha256": FOCUSED, "source_evidence_sha256": BASELINE,
              "ledger_sha256": LEDGER, "cohort_sha256": COHORT, "rows": rows}
    require(fingerprint(packet) == INPUT_SHA, "Projection differs from registered historical input")
    return packet


def read_limited(path):
    with path.open("rb") as stream:
        return stream.read(MAX_PACKET_BYTES + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("focused", "baseline", "rows", "output"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    directory = args.rows.resolve(strict=True)

    def load_row(witness):
        path = (directory / (witness["id"] + ".json")).resolve(strict=True)
        require(path.parent == directory, "Checkpoint is outside scoped historical source directory")
        return read_limited(path)

    packet = project(read_limited(args.focused), load_row, read_limited(args.baseline))
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as temporary:
        temporary.write(canonical(packet))
        temporary.flush()
        os.fsync(temporary.fileno())
        os.link(temporary.name, args.output)
    print(INPUT_SHA)


if __name__ == "__main__":
    main()
