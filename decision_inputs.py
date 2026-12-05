"""Recover the eight frozen PDF predictions and their original issue-date ledger checks."""

import argparse
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import tempfile


PREDICTIONS = "cb2cb5c60684843977c25db53ebe8658573a62afa2a11e3f9e429259f1404fd3"
EVIDENCE = "225251df507c6a8f7b55f3757152f144427894f42ace8ec51495fe121b6e92dd"
COHORT = "ee25a67031e76ccceada06243563261402a096df03aa1b02fa0b79867fe85452"
LEDGER = "da085e7e634b5e34a338ff47800265d7730214bf35da7ac1c90f0e8a9cd8f41c"
EVIDENCE_RELEASE = "590c069b43ac625ee554489e5fd0b9c4a429f1621632fad1a58b842078c3ad4c"
EVIDENCE_PREAMBLE = "2c7e68eb3ecb9bf47c62f772b1ceb4b2bcbaf1bcd5cea6a3e39d5a1fbc78185c"
MAX_PACKET_BYTES = 2 * 1024 * 1024
COMPARISONS = {"paid_before_invoice_issue", "printed_name_matches_vendor",
               "printed_uid_matches_vendor", "printed_iban_matches_vendor"}
ADDRESS_FIELDS = {"street", "house_number", "zip", "city", "country"}


def require(condition, cause):
    if not condition:
        raise ValueError(cause)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value):
    return sha256(canonical(value)).hexdigest()


def exact_keys(value, keys):
    return type(value) is dict and value.keys() == keys


def checked_packet(raw, digest):
    require(len(raw) <= MAX_PACKET_BYTES and sha256(raw).hexdigest() == digest, "Unexpected source packet bytes")
    content = json.loads(raw)
    require(canonical(content) == raw, "Source packet uses a different serialization")
    return content


def validate_extraction(value):
    require(exact_keys(value, {"issuer", "payment", "number", "issued_on", "due_on", "currency", "total", "subtotal"}),
            "Unexpected extraction fields")
    issuer, payment = value["issuer"], value["payment"]
    require(exact_keys(issuer, {"name", "uid", "address"}) and exact_keys(issuer["address"], ADDRESS_FIELDS)
            and exact_keys(payment, {"iban", "reference"}), "Unexpected nested extraction fields")
    strings = [value[k] for k in ("number", "issued_on", "due_on", "currency")]
    strings.extend([issuer["name"], issuer["uid"], *issuer["address"].values(), *payment.values()])
    require(all(s is None or (type(s) is str and len(s) <= 1024) for s in strings), "Invalid extraction scalar")
    for field in ("subtotal", "total"):
        amount = value[field]
        require(amount is None or (type(amount) in (int, float) and abs(amount) <= 1e308 and math.isfinite(amount)),
                "Invalid extracted amount")


def validate_ledger(value):
    require(exact_keys(value, COMPARISONS | {"vendor_match_count", "blacklist_match"}), "Unexpected ledger fields")
    require(type(value["vendor_match_count"]) is int and value["vendor_match_count"] >= 0
            and type(value["blacklist_match"]) is bool
            and all(value[k] is None or type(value[k]) is bool for k in COMPARISONS), "Invalid ledger scalar")


def ledger_from_capture(capture):
    require(capture["source"] == "rendered_pdf" and type(capture["prompt"]) is str, "Unexpected capture source")
    parts = capture["prompt"].split("\n")
    require(len(parts) == 3 and sha256(parts[0].encode()).hexdigest() == EVIDENCE_PREAMBLE
            and parts[2] == "Decision:", "Unknown frozen evidence grammar")
    payload = json.loads(parts[1])
    require(canonical(payload) == parts[1].encode() and exact_keys(payload, {
        "as_of_issue_registry", "amounts_dates_currency", "printed_status", "creditor_iban_checksum_valid"
    }), "Unexpected frozen evidence payload")
    ledger = payload["as_of_issue_registry"]
    validate_ledger(ledger)
    return ledger


def blind_row(prediction, capture):
    require(prediction["split"] == "train" and prediction["status"] == "accepted"
            and re.fullmatch(r"doc-[0-9a-f]{12}", prediction["id"])
            and re.fullmatch(r"[a-f0-9]{64}", prediction["pdf_sha256"]), "Unexpected source row")
    require(prediction["id"] == capture["id"] and prediction["pdf_sha256"] == capture["pdf_sha256"]
            and fingerprint(prediction) == capture["checkpoint_sha256"], "Mismatched PDF or checkpoint")
    extraction = prediction["extraction"]
    validate_extraction(extraction)
    ledger = ledger_from_capture(capture["evidence"])
    flags_hash = fingerprint(ledger)
    require(flags_hash == prediction["flags_sha256"], "Ledger checks differ from the frozen PDF prediction")
    return {"id": prediction["id"], "pdf_sha256": prediction["pdf_sha256"],
            "extraction_sha256": fingerprint(extraction), "flags_sha256": flags_hash,
            "extraction": extraction, "ledger": ledger}


def project(predictions_raw, evidence_raw):
    predictions = checked_packet(predictions_raw, PREDICTIONS)
    evidence = checked_packet(evidence_raw, EVIDENCE)
    require(predictions["phase"] == "exploratory_train_only" and predictions["ledger_sha256"] == LEDGER
            and evidence["stage_output"] == "pdf-evidence" and evidence["release_sha256"] == EVIDENCE_RELEASE
            and evidence["data"]["combined_sha256"] == PREDICTIONS, "Unexpected evidence provenance")
    documents, captures = predictions["documents"], evidence["data"]["rows"]
    require(type(documents) is list and type(captures) is list and len(documents) == len(captures) == 8,
            "Expected eight paired documents")
    rows = [blind_row(doc, cap) for doc, cap in zip(documents, captures, strict=True)]
    ids = [r["id"] for r in rows]
    require(len(set(ids)) == 8 and fingerprint(sorted(ids)) == COHORT, "Unexpected cohort membership")
    return {"schema": 1, "source_predictions_sha256": PREDICTIONS, "source_evidence_sha256": EVIDENCE,
            "ledger_sha256": LEDGER, "cohort_sha256": COHORT, "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.predictions.open("rb") as prediction_file, args.evidence.open("rb") as evidence_file:
        data = canonical(project(prediction_file.read(MAX_PACKET_BYTES + 1), evidence_file.read(MAX_PACKET_BYTES + 1)))
    # A read-only hash-bound packet is published atomically. An existing output is never replaced.
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as temporary:
        temporary.write(data)
        temporary.flush()
        os.fsync(temporary.fileno())
        os.link(temporary.name, args.output)
    print(sha256(data).hexdigest())


if __name__ == "__main__":
    main()
