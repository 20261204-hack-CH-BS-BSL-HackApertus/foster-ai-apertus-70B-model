"""Generate and seal one native Apertus disposition for each previously opened PDF."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
from time import monotonic

from decision_inputs import (
    COHORT, EVIDENCE, LEDGER, PREDICTIONS, canonical, exact_keys, fingerprint,
    require, validate_extraction, validate_ledger,
)
from model import CONTEXT_TOKENS, MANIFEST_SHA, MODEL, REVISION, NativeModel


PROTOCOL_SHA = "f539be8b581ed62c4ce65a7fb31b98c19244f56aed96cf01c0d82653be0d7d37"
INPUT_SHA = "385dc44ef17e54d370bd65e4a6cb71215ac99be58b0131794fcf47bda07c029a"
BINDINGS = {"source_predictions_sha256": PREDICTIONS, "source_evidence_sha256": EVIDENCE,
            "ledger_sha256": LEDGER, "cohort_sha256": COHORT}
REFERENCES = {"id", "pdf_sha256", "extraction_sha256", "flags_sha256"}


def utc():
    return datetime.now(timezone.utc).isoformat()


def read_bound(path, digest):
    with path.open("rb") as stream:
        raw = stream.read(1_048_577)
    require(len(raw) <= 1_048_576 and sha256(raw).hexdigest() == digest, "Unexpected artifact digest")
    return json.loads(raw)


def validated_rows(packet):
    require(exact_keys(packet, {"schema", "rows", *BINDINGS}) and packet["schema"] == 1
            and all(packet[k] == v for k, v in BINDINGS.items()), "Incorrect input provenance")
    rows = packet["rows"]
    require(type(rows) is list and len(rows) == 8, "Expected exactly eight rows")
    for row in rows:
        require(exact_keys(row, REFERENCES | {"extraction", "ledger"})
                and re.fullmatch(r"doc-[0-9a-f]{12}", row["id"])
                and re.fullmatch(r"[0-9a-f]{64}", row["pdf_sha256"]), "Incorrect row provenance")
        validate_extraction(row["extraction"])
        validate_ledger(row["ledger"])
        require(fingerprint(row["extraction"]) == row["extraction_sha256"]
                and fingerprint(row["ledger"]) == row["flags_sha256"], "Changed invoice evidence")
    require(fingerprint(sorted(r["id"] for r in rows)) == COHORT, "Changed cohort")
    return rows


def messages_for(row, protocol):
    payload = canonical({"extraction": row["extraction"], "ledger": row["ledger"]}).decode()
    return [{"role": "system", "content": protocol["system"]},
            {"role": "user", "content": protocol["user_prefix"] + payload}]


def answer_ids(tokenizer, protocol):
    ids = {}
    for letter in protocol["tokens"]:
        tokens = tokenizer.encode(letter, add_special_tokens=False)
        require(len(tokens) == 1 and tokenizer.decode(tokens, skip_special_tokens=False) == letter,
                "Each answer must be exactly one reversible native token")
        ids[tokens[0]] = letter
    require(set(ids.values()) == {"Y", "N"}, "Decision tokens must be distinct")
    return ids


def generate_one(native, row, protocol, answers):
    import torch

    messages = messages_for(row, protocol)
    batch = native.tokenizer.apply_chat_template(messages, **protocol["chat_template_options"],
        tokenize=True, return_tensors="pt", return_dict=True)
    token_ids = batch.input_ids[0].tolist()
    count = len(token_ids)
    require(0 < count <= protocol["max_input_tokens"] and count + 1 <= CONTEXT_TOKENS,
            "Rendered invoice exceeds context")
    allowed = sorted(answers)
    started = monotonic()
    with torch.inference_mode():
        sequences = native.model.generate(**batch.to(native.device), do_sample=False, use_cache=True,
            max_new_tokens=1, num_beams=1, num_return_sequences=1,
            prefix_allowed_tokens_fn=lambda batch_index, prefix: allowed)
    elapsed = monotonic() - started
    require(sequences.shape == (1, count + 1) and sequences[0, :count].tolist() == token_ids,
            "Native generation changed the prompt or produced an unexpected token count")
    token = sequences[0, count].item()
    require(token in answers, "Native result outside the answer constraint")
    letter = answers[token]
    record = {k: row[k] for k in REFERENCES}
    record.update({"prompt_sha256": fingerprint(messages), "input_ids_sha256": fingerprint(token_ids),
                   "prompt_tokens": count, "completion_tokens": 1, "native_calls": 1,
                   "native_answer": letter, "generated_token_id": token, "disposition": protocol["tokens"][letter],
                   "generation_s": round(elapsed, 6)})
    return dict(record, forecast_sha256=fingerprint(record))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("input", "output", "snapshot", "protocol"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--threads", type=int, required=True)
    args = parser.parse_args()
    protocol = read_bound(args.protocol, PROTOCOL_SHA)
    require((protocol["model"], protocol["revision"], protocol["checkpoint_manifest_sha256"])
            == (MODEL, REVISION, MANIFEST_SHA) and args.threads == protocol["threads"] == 24,
            "Different model, checkpoint or CPU configuration")
    require(not args.output.exists(), "Forecast already sealed")
    rows = validated_rows(read_bound(args.input, INPUT_SHA))
    started = utc()
    before_load = monotonic()
    native = NativeModel(args.snapshot, "cpu-bf16", args.threads)
    load_s = monotonic() - before_load
    answers = answer_ids(native.tokenizer, protocol)
    forecasts = [generate_one(native, row, protocol, answers) for row in rows]
    result = {"schema": 1, "model": MODEL, "revision": REVISION, "image": protocol["image"],
              "checkpoint_manifest_sha256": MANIFEST_SHA, "profile": "cpu-bf16", "threads": args.threads,
              "input_sha256": INPUT_SHA, "protocol_sha256": PROTOCOL_SHA,
              "runner_sha256": sha256(Path(__file__).read_bytes()).hexdigest(), **BINDINGS,
              "native_calls": len(forecasts), "answer_token_ids": {letter: k for k, letter in answers.items()},
              "training": False, "started_utc": started, "sealed_utc": utc(), "load_s": round(load_s, 6),
              "rows": forecasts}
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as output:
        output.write(canonical(result))
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, args.output)


if __name__ == "__main__":
    main()
