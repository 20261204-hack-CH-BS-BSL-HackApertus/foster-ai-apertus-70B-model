"""Seal native Apertus forecasts for the registered 24 historical focused extractions."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import tempfile
from time import monotonic

from decision_batch import PROTOCOL_SHA, REFERENCES, answer_ids, generate_one, read_bound, utc
from decision_inputs import (
    LEDGER, canonical, exact_keys, fingerprint, require, validate_extraction, validate_ledger,
)
from historical_inputs import BASELINE, COHORT, FOCUSED, INPUT_SHA, RUN_ID
from model import MANIFEST_SHA, MODEL, REVISION, NativeModel


BINDINGS = {
    "source_predictions_sha256": FOCUSED, "source_evidence_sha256": BASELINE,
    "cohort_sha256": COHORT, "ledger_sha256": LEDGER,
}
# The original protocol file also describes its eight-row cohort. Only its inference
# configuration applies to this run. The historical input and seal use BINDINGS above.
INFERENCE_FIELDS = (
    "model", "revision", "image", "checkpoint_manifest_sha256", "system", "user_prefix",
    "tokens", "chat_template_options", "max_input_tokens", "max_new_tokens", "threads",
)
ANSWER_IDS = {1078: "N", 1089: "Y"}


def validated_rows(packet):
    require(exact_keys(packet, {"schema", "rows", *BINDINGS}) and type(packet["schema"]) is int
            and packet["schema"] == 1 and all(packet[k] == v for k, v in BINDINGS.items()),
            "Incorrect historical input provenance")
    rows = packet["rows"]
    require(type(rows) is list and len(rows) == 24, "Expected exactly 24 historical rows")
    for row in rows:
        require(exact_keys(row, REFERENCES | {"extraction", "ledger"}) and type(row["id"]) is str
                and re.fullmatch(r"doc-[0-9a-f]{12}", row["id"]) and type(row["pdf_sha256"]) is str
                and re.fullmatch(r"[0-9a-f]{64}", row["pdf_sha256"]), "Incorrect row provenance")
        validate_extraction(row["extraction"])
        validate_ledger(row["ledger"])
        require(fingerprint(row["extraction"]) == row["extraction_sha256"]
                and fingerprint(row["ledger"]) == row["flags_sha256"], "Changed invoice evidence")
    ids = [row["id"] for row in rows]
    require(len(set(ids)) == 24 and fingerprint(sorted(ids)) == COHORT, "Changed historical cohort")
    return rows


def run(input_path, output_path, snapshot, protocol_path, threads):
    original = read_bound(protocol_path, PROTOCOL_SHA)
    protocol = {key: original[key] for key in INFERENCE_FIELDS}
    require((protocol["model"], protocol["revision"], protocol["checkpoint_manifest_sha256"])
            == (MODEL, REVISION, MANIFEST_SHA) and threads == protocol["threads"] == 24
            and protocol["max_new_tokens"] == 1, "Different model, checkpoint or CPU configuration")
    require(not output_path.exists(), "Forecast already sealed")
    rows = validated_rows(read_bound(input_path, INPUT_SHA))
    started = utc()
    before_load = monotonic()
    native = NativeModel(snapshot, "cpu-bf16", threads)
    load_s = monotonic() - before_load
    answers = answer_ids(native.tokenizer, protocol)
    require(answers == ANSWER_IDS, "Changed native decision tokens")
    forecasts = [generate_one(native, row, protocol, answers) for row in rows]
    result = {
        "schema": 1, "run_id": RUN_ID, "model": MODEL, "revision": REVISION, "image": protocol["image"],
        "checkpoint_manifest_sha256": MANIFEST_SHA, "profile": "cpu-bf16", "threads": threads,
        "input_sha256": INPUT_SHA, "protocol_sha256": PROTOCOL_SHA,
        "runner_sha256": sha256(Path(__file__).read_bytes()).hexdigest(), **BINDINGS,
        "native_calls": len(forecasts), "answer_token_ids": {v: k for k, v in answers.items()},
        "training": False, "started_utc": started, "sealed_utc": utc(), "load_s": round(load_s, 6),
        "rows": forecasts,
    }
    with tempfile.NamedTemporaryFile(dir=output_path.parent) as temporary:
        temporary.write(canonical(result))
        temporary.flush()
        os.fsync(temporary.fileno())
        os.link(temporary.name, output_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("input", "output", "snapshot", "protocol"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--threads", type=int, required=True)
    args = parser.parse_args()
    run(args.input, args.output, args.snapshot, args.protocol, args.threads)


if __name__ == "__main__":
    main()
