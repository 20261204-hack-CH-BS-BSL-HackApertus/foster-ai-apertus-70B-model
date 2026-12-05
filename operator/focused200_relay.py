"""Relay the registered Azure test shards into a read-only inbox for the offline native model."""

import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from uuid import UUID


RUN = "6e5e80c1-b753-4875-909e-bea168740a35"
DATASET = "focused200"
COUNT = 200
SHARDS = 18
MAX_BYTES = 2 * 1024**2
BINDING_BYTES = 1024**2
INITIAL_FIELDS = {"schema", "run_id", "scope", "roster_sha256", "roster_receipt_sha256", "source_release_sha256",
                  "source_authorization_sha256", "source_emitter_sha256", "plan_sha256", "organizer_manifest_sha256",
                  "organizer_template_sha256", "ledger_sha256", "inference_protocol_sha256", "model_descriptor_sha256",
                  "roster"}
CHUNK_FIELDS = {"schema", "run_id", "sequence", "initial_sha256", "previous_sha256", "shard",
                "source_outer_sha256", "outer", "index", "packet"}
FINAL_FIELDS = {"schema", "run_id", "initial_sha256", "input_sha256", "binding_sha256", "case_sha256"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def document(raw):
    value = json.loads(raw)
    require(type(value) is dict and canonical(value) == raw, "Noncanonical relay document")
    return value


def is_digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def new_file(path, raw, mode, staging):
    """The link publishes fully written bytes atomically and prevents replacement on replay."""
    with tempfile.NamedTemporaryFile(dir=staging) as pending:
        pending.write(raw)
        pending.flush()
        os.fchmod(pending.fileno(), mode)
        os.fsync(pending.fileno())
        try:
            os.link(pending.name, path)
        except FileExistsError:
            require(not path.is_symlink() and path.is_file() and path.stat().st_size == len(raw)
                    and path.read_bytes() == raw, "Existing relay artifact differs")
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def original(versions, kind):
    path = versions / (kind + ".json")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 512, "Invalid relay version artifact")
    receipt = document(path.read_bytes())
    require(set(receipt) == {"kind", "body_sha256", "etag"} and receipt["kind"] == kind
            and is_digest(receipt["body_sha256"]), "Invalid original object version")
    return receipt


def base_metadata(binding):
    require(binding["run_id"] == RUN and binding["dataset_id"] == DATASET
            and str(UUID(binding["vm_id"])) == binding["vm_id"] and is_digest(binding["registration_sha256"])
            and is_digest(binding["initial_sha256"]), "Invalid relay registration")
    return {"runid": RUN, "datasetid": DATASET, "vmid": binding["vm_id"],
            "registrationsha256": binding["registration_sha256"]}


def verified(triple, kind, limit, meta, expected, versions):
    raw, etag, actual = triple
    require(type(raw) is bytes and 0 < len(raw) <= limit, "Azure object exceeds relay bounds")
    sha = digest(raw)
    require(expected is None or expected == sha, "Private relay input digest changed")
    require(isinstance(etag, str) and re.fullmatch(r'"0x[0-9a-fA-F]+"', etag), "Missing original Azure ETag")
    if kind not in ("input", "binding"):
        meta = dict(meta, bodysha256=sha)
    require(actual == dict(meta, kind=kind), "Azure object metadata differs from the registered grant")
    receipt = {"kind": kind, "body_sha256": sha, "etag": etag}
    new_file(versions / (kind + ".json"), canonical(receipt), 0o600, versions)
    return raw, receipt


def budget(remaining):
    left = remaining()
    if type(left) not in (int, float) or not math.isfinite(left) or left <= 0:
        raise TimeoutError("Stream generation deadline reached")
    return left


class Reader:
    def __init__(self, binding, versions, fetch, remaining, sleep):
        self.base = base_metadata(binding)
        self.streaming = dict(self.base, initialsha256=binding["initial_sha256"])
        self.versions, self.fetch, self.remaining, self.sleep = versions, fetch, remaining, sleep

    def get(self, key, kind, *, pair=None):
        expected = None if pair is None else pair[kind + "_sha256"]
        meta = self.streaming if pair is None else dict(self.base, inputsha256=pair["input_sha256"],
                                                       bindingsha256=pair["binding_sha256"])
        prior = original(self.versions, kind)
        limit = BINDING_BYTES if kind == "binding" else MAX_BYTES
        try:
            triple = self.fetch(key, max_bytes=limit, expected_etag=prior["etag"] if prior else None,
                                timeout_s=min(15.0, budget(self.remaining)))
        except FileNotFoundError:
            require(prior is None, "An original Azure object disappeared")
            return None
        budget(self.remaining)
        return verified(triple, kind, limit, meta, expected, self.versions)

    def pause(self):
        self.sleep(min(3.0, budget(self.remaining)))


def verify_initial(raw):
    initial = document(raw)
    require(set(initial) == INITIAL_FIELDS and type(initial["schema"]) is int and initial["schema"] == 1
            and initial["run_id"] == RUN and initial["scope"] == "focused_competition_test_200"
            and all(is_digest(initial[k]) for k in INITIAL_FIELDS if k.endswith("_sha256")),
            "Unexpected stream initialization")
    roster = initial["roster"]
    require(isinstance(roster, list) and len(roster) == COUNT and digest(canonical(roster)) == initial["roster_sha256"],
            "Initial stream roster changed")
    for i, row in enumerate(roster):
        require(type(row["split_ordinal"]) is int and row["split_ordinal"] == i and type(row["ordinal"]) is int
                and 0 <= row["ordinal"] < 208 and type(row["shard"]) is int and row["shard"] == row["ordinal"] % SHARDS
                and isinstance(row["id"], str) and is_digest(row["pdf_sha256"]), "Invalid initial stream membership")
    require(len({r["id"] for r in roster}) == len({r["ordinal"] for r in roster}) == COUNT, "Duplicate roster member")
    return roster


def verify_chunk(raw, sequence, previous, initial_sha, roster, shards, seen):
    group = document(raw)
    require(set(group) == CHUNK_FIELDS and type(group["schema"]) is int and group["schema"] == 1
            and group["run_id"] == RUN and type(group["sequence"]) is int and group["sequence"] == sequence
            and group["previous_sha256"] == previous and group["initial_sha256"] == initial_sha
            and group["source_outer_sha256"] == digest(canonical(group["outer"])), "Invalid stream source or hash chain")
    shard = group["shard"]
    require(type(shard) is int and 0 <= shard < SHARDS and shard not in shards, "Invalid or repeated source shard")
    test_ref = group["outer"]["splits"]["test"]
    require(group["outer"]["scope"] == "shard" and digest(canonical(group["index"])) == test_ref["manifest_sha256"]
            and digest(canonical(group["packet"])) == test_ref["packet_sha256"], "Unbound source test objects")
    members = [member for member in roster if member["shard"] == shard]
    witnesses, rows = group["index"]["rows"], group["packet"]["rows"]
    require(isinstance(witnesses, list) and isinstance(rows, list) and len(witnesses) == len(rows) == len(members)
            and len(rows) > 0, "Incomplete source shard")
    for w, row, member in zip(witnesses, rows, members, strict=True):
        position = w["split_ordinal"]
        value = digest(canonical(row))
        require(type(position) is int and position not in seen and type(w["ordinal"]) is int
                and all(w[k] == member[k] for k in ("id", "ordinal", "split_ordinal"))
                and row["id"] == member["id"] and row["pdf_sha256"] == member["pdf_sha256"]
                and w["blind_row_sha256"] == value and is_digest(w["case_sha256"])
                and w["logical_input_sha256"] == digest(canonical({"extraction": row["extraction"], "ledger": row["ledger"]})),
                "Mismatched blind shard witness")
        seen[position] = w["case_sha256"], value
    shards.add(shard)


def verify_final(raw, initial_sha, seen):
    marker = document(raw)
    require(set(marker) == FINAL_FIELDS and type(marker["schema"]) is int and marker["schema"] == 1
            and marker["run_id"] == RUN and marker["initial_sha256"] == initial_sha
            and is_digest(marker["input_sha256"]) and is_digest(marker["binding_sha256"]), "Invalid final commitment")
    cases = marker["case_sha256"]
    require(isinstance(cases, list) and len(cases) == COUNT and all(is_digest(x) for x in cases)
            and len(set(cases)) == COUNT and all(cases[i] == case for i, (case, _) in seen.items()),
            "Final cases differ from published source shards")
    return marker


def finish(inbox, reader, terminal, history, initial_sha, initial_etag, roster, seen):
    raw_final, final_version = terminal
    marker = verify_final(raw_final, initial_sha, seen)
    pair = {}
    for kind in ("input", "binding"):
        version = reader.get(kind + ".json", kind, pair=marker)
        require(version is not None, "Final commitment preceded its input or binding on Azure")
        pair[kind] = version
    raw_input, raw_binding = pair["input"][0], pair["binding"][0]
    packet, binding = document(raw_input), document(raw_binding)
    rows = packet["rows"]
    require(packet["run_id"] == binding["run_id"] == RUN and type(rows) is list and len(rows) == COUNT
            and binding["input_sha256"] == marker["input_sha256"] and binding["input_bytes"] == len(raw_input)
            and binding["ordered_case_witnesses_sha256"] == digest(canonical(marker["case_sha256"]))
            and all(row["id"] == member["id"] and row["pdf_sha256"] == member["pdf_sha256"]
                    for member, row in zip(roster, rows, strict=True))
            and all(digest(canonical(rows[i])) == expected for i, (_, expected) in seen.items()),
            "Full roster, focused inputs or binding differs from committed shards")
    budget(reader.remaining)
    for kind in ("input", "binding"):
        new_file(inbox / (kind + ".json"), pair[kind][0], 0o444, reader.versions)
    budget(reader.remaining)
    new_file(inbox / "final.json", raw_final, 0o444, reader.versions)
    return {"initial_etag": initial_etag, "input_sha256": marker["input_sha256"], "binding_sha256": marker["binding_sha256"],
            "input_etag": pair["input"][1]["etag"], "binding_etag": pair["binding"][1]["etag"],
            "prefix_receipts": [*history, final_version]}


def relay_packets(inbox, *, binding, initial, fetch, remaining, sleep=time.sleep, versions=None):
    """Fetch receives a relative key, limit, previously pinned ETag and remaining request budget.

    Return bytes, the strong ETag and unprefixed Azure metadata from a managed-identity HEAD/If-Match GET.
    Only a confirmed missing blob is reported as FileNotFoundError. The initial triple was fetched by the guest.
    """
    inbox = Path(inbox)
    require(inbox.resolve(strict=True) == inbox and inbox.is_dir(), "Unsafe native inbox")
    versions = Path(versions) if versions is not None else inbox.parent / ".focused200-relay-versions"
    require(versions.parent.resolve(strict=True) == versions.parent and not versions.is_symlink()
            and not versions.is_relative_to(inbox), "Unsafe first-version receipt directory")
    versions.mkdir(mode=0o700, exist_ok=True)
    require(versions.is_dir() and versions.stat().st_mode & 0o077 == 0, "Expected a private first-version directory")
    reader = Reader(binding, versions, fetch, remaining, sleep)
    budget(remaining)
    initial_sha = binding["initial_sha256"]
    raw, initial_version = verified(initial, "initial", MAX_BYTES, reader.streaming, initial_sha, versions)
    require(binding.get("initial_etag", initial_version["etag"]) == initial_version["etag"], "Initial ETag changed")
    roster = verify_initial(raw)
    seen, shards, history = {}, set(), []
    previous = initial_sha
    terminal = None
    while True:
        sequence = len(history) + 1
        chunk = None
        if sequence <= SHARDS:
            chunk = reader.get(f"stream/{sequence:04d}.json", f"chunk{sequence:04d}")
        if chunk is not None:
            body, version = chunk
            verify_chunk(body, sequence, previous, initial_sha, roster, shards, seen)
            budget(remaining)
            new_file(inbox / f"{sequence:04d}.json", body, 0o444, versions)
            previous = version["body_sha256"]
            history.append(version)
        elif terminal is not None:
            return finish(inbox, reader, terminal, history, initial_sha, initial_version["etag"], roster, seen)
        else:
            terminal = reader.get("stream/final.json", "final")
            if terminal is None:
                reader.pause()
            # Check the next chunk again after seeing final. Its upload may have followed the previous 404.
