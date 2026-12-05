"""Journal and seal one constrained native forecast per registered focused test invoice."""

import argparse
from contextlib import contextmanager
from datetime import datetime
import fcntl
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
from time import monotonic, sleep, time
from uuid import UUID

from decision_batch import PROTOCOL_SHA, REFERENCES, answer_ids, generate_one, messages_for, read_bound, utc
from decision_inputs import canonical, exact_keys, fingerprint, require
from focused200_inputs import RUN_ID, validated
from focused200_stream import full_ready, next_piece, open_initial
from model import MANIFEST_SHA, MODEL, REVISION, NativeModel


SIZE = 200
ANSWER_IDS = {1078: "N", 1089: "Y"}
FORECAST_KEYS = REFERENCES | {
    "prompt_sha256", "input_ids_sha256", "prompt_tokens", "completion_tokens", "native_calls",
    "native_answer", "generated_token_id", "disposition", "generation_s", "forecast_sha256",
}


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, value):
    # Exclusive link publication avoids overwriting a receipt another execution produced.
    with tempfile.NamedTemporaryFile(prefix=".pending-", dir=path.parent) as temporary:
        temporary.write(canonical(value))
        temporary.flush()
        os.fsync(temporary.fileno())
        os.link(temporary.name, path)
        sync_directory(path.parent)


def read_record(path):
    require(stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size <= 1_048_576, "Invalid journal record")
    raw = path.read_bytes()
    value = json.loads(raw)
    require(canonical(value) == raw, "Noncanonical journal record")
    return value


@contextmanager
def locked(journal):
    try:
        journal.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        sync_directory(journal.parent)
    info = journal.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Expected an owner-only journal directory")
    fd = os.open(journal, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("A focused run already holds the journal") from error
        yield
    finally:
        os.close(fd)


def vm_id_hash():
    # The networkless container receives the host's independently verified Azure IMDS vmId.
    value = os.environ.get("FOSTER_AZURE_VM_ID", "")
    require(re.fullmatch(r"[0-9a-fA-F-]{36}", value) is not None, "Missing Azure VM identity")
    instance = UUID(value)
    require(instance.int != 0 and str(instance) == value.lower(), "Invalid Azure VM identity")
    return fingerprint(str(instance))


def expected_intent(index, row, protocol, registered):
    return {"ordinal": index, "registration_sha256": registered, **{key: row[key] for key in REFERENCES},
            "prompt_sha256": fingerprint(messages_for(row, protocol))}


def valid_seconds(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def verify_forecast(forecast, intent, protocol):
    require(exact_keys(forecast, FORECAST_KEYS)
            and all(forecast[key] == intent[key] for key in REFERENCES | {"prompt_sha256"}),
            "Forecast differs from the registered row or prompt")
    token = forecast["generated_token_id"]
    letter = forecast["native_answer"]
    require(type(token) is int and token in ANSWER_IDS and ANSWER_IDS[token] == letter
            and protocol["tokens"][letter] == forecast["disposition"], "Invalid registered native answer")
    require(type(forecast["native_calls"]) is int and forecast["native_calls"] == 1
            and type(forecast["completion_tokens"]) is int and forecast["completion_tokens"] == 1
            and type(forecast["prompt_tokens"]) is int and 0 < forecast["prompt_tokens"] <= protocol["max_input_tokens"]
            and type(forecast["input_ids_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", forecast["input_ids_sha256"])
            and valid_seconds(forecast["generation_s"]), "Invalid native forecast measurements")
    require(forecast["forecast_sha256"] == fingerprint({k: v for k, v in forecast.items() if k != "forecast_sha256"}),
            "Native forecast digest differs")


def checked_completion(value, intent, protocol):
    require(exact_keys(value, {"intent_sha256", "forecast", "load_s", "committed_utc", "completion_sha256"})
            and value["completion_sha256"] == fingerprint({k: v for k, v in value.items() if k != "completion_sha256"})
            and value["intent_sha256"] == fingerprint(intent) and valid_seconds(value["load_s"])
            and isinstance(value["committed_utc"], str), "Completion differs from its intent")
    verify_forecast(value["forecast"], intent, protocol)
    return value


def row_paths(directory, index):
    return directory / f"{index:03}.intent.json", directory / f"{index:03}.done.json"


def restore_prefix(journal, intents, protocol):
    completed = []
    for i, intent in enumerate(intents):
        intent_file, done_file = row_paths(journal, i)
        if not os.path.lexists(intent_file) and not os.path.lexists(done_file):
            continue
        require(i == len(completed), "Noncontiguous private journal")
        require(os.path.lexists(intent_file), "Completion without a native call intent")
        require(canonical(read_record(intent_file)) == canonical(intent), "Existing native call intent differs")
        require(os.path.lexists(done_file), "Ambiguous native call intent prevents replay")
        completed.append(checked_completion(read_record(done_file), intent, protocol))
    return completed


def finish_rows(rows, intents, completed, journal, snapshot, protocol, threads):
    if len(completed) == SIZE:
        return
    first = len(completed)
    start = monotonic()
    native = NativeModel(snapshot, "cpu-bf16", threads)
    load_s = round(monotonic() - start, 6)
    answers = answer_ids(native.tokenizer, protocol)
    require(answers == ANSWER_IDS, "Different native answer token IDs")
    for i in range(first, SIZE):
        intent_path, done_path = row_paths(journal, i)
        publish(intent_path, intents[i])
        forecast = generate_one(native, rows[i], protocol, answers)
        verify_forecast(forecast, intents[i], protocol)
        completion = {"intent_sha256": fingerprint(intents[i]), "forecast": forecast,
                      "load_s": load_s if i == first else 0, "committed_utc": utc()}
        completion["completion_sha256"] = fingerprint(completion)
        publish(done_path, completion)
        completed.append(completion)


BINDING_FIELDS = (
    "input_sha256", "ledger_sha256", "cohort_sha256", "order_sha256", "pdf_order_sha256",
    "source_release_sha256", "plan_sha256", "organizer_manifest_sha256", "organizer_template_sha256",
    "original_checkpoint_set_sha256", "source_full_manifest_sha256", "source_test_manifest_sha256",
    "source_test_packet_sha256", "ordered_case_witnesses_sha256", "ordered_logical_inputs_sha256",
    "ordered_prompts_sha256", "inference_protocol_sha256", "model_descriptor_sha256",
    "source_frozen_sha256", "focused_submission_sha256",
)
NATIVE_RUNNER_SHA = "c472088a2e98321b9081de2b2a2ce71e75ffc6b4d9f9e3b6958ff0a01642b93f"


def registration_for(packet, binding, binding_digest, protocol, threads):
    require(packet["run_id"] == binding["run_id"] == RUN_ID and binding["scope"] == "focused_competition_test_200"
            and binding["row_count"] == len(packet["rows"]) == SIZE and binding["input_sha256"] == fingerprint(packet)
            and binding["inference_protocol_sha256"] == PROTOCOL_SHA, "Invalid focused registration")
    require(all(type(binding[k]) is str and re.fullmatch(r"[0-9a-f]{64}", binding[k]) for k in BINDING_FIELDS),
            "Incomplete focused source fingerprints")
    require((protocol["model"], protocol["revision"], protocol["checkpoint_manifest_sha256"])
            == (MODEL, REVISION, MANIFEST_SHA) and threads == protocol["threads"] == 24
            and protocol["max_new_tokens"] == 1, "Different native model, checkpoint or CPU configuration")
    from decision_batch import __file__ as native_source
    require(sha256(Path(native_source).read_bytes()).hexdigest() == NATIVE_RUNNER_SHA, "Changed native generator")
    return {
        "schema": 1, "run_id": RUN_ID, "scope": binding["scope"], "row_count": binding["row_count"],
        "input_bytes": binding["input_bytes"], **{k: binding[k] for k in BINDING_FIELDS},
        "binding_sha256": binding_digest, "model": MODEL, "revision": REVISION, "image": protocol["image"],
        "checkpoint_manifest_sha256": MANIFEST_SHA, "profile": "cpu-bf16", "threads": threads,
        "protocol_sha256": PROTOCOL_SHA, "runner_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "native_runner_sha256": NATIVE_RUNNER_SHA, "vm_id_sha256": vm_id_hash(),
    }


def register(journal, registration):
    path = journal / "registration.json"
    allowed = {p.name for i in range(SIZE) for p in row_paths(journal, i)} | {path.name}
    if "initial_sha256" in registration:
        allowed.add("final-registration.json")
    files = {p.name for p in journal.iterdir() if not p.name.startswith(".pending-")}
    require(files <= allowed, "Unexpected private journal content")
    if path.name not in files:
        require(not files, "Prior journal is missing its registration")
        publish(path, {"registration": registration, "started_utc": utc()})
    saved = read_record(path)
    require(exact_keys(saved, {"registration", "started_utc"}) and canonical(saved["registration"]) == canonical(registration)
            and type(saved["started_utc"]) is str, "Journal belongs to a different registration or Azure VM")
    return saved


def run(input_path, binding_path, binding_digest, output, journal, snapshot, protocol_path, threads):
    require(type(binding_digest) is str and re.fullmatch(r"[0-9a-f]{64}", binding_digest),
            "Invalid authenticated binding digest")
    packet, binding = validated(input_path, binding_path, binding_digest)
    protocol = read_bound(protocol_path, PROTOCOL_SHA)
    registration = registration_for(packet, binding, binding_digest, protocol, threads)
    require(journal.name == "journal" and journal.parent.resolve() == output.parent.resolve()
            and output.name != journal.name, "Expected a single journal beside the seal")
    with locked(journal):
        saved = register(journal, registration)
        rows = packet["rows"]
        registered = fingerprint(saved)
        intents = [expected_intent(i, row, protocol, registered) for i, row in enumerate(rows)]
        require(fingerprint([item["prompt_sha256"] for item in intents]) == binding["ordered_prompts_sha256"],
                "Rendered prompts differ from the focused registration")
        completed = restore_prefix(journal, intents, protocol)
        if os.path.lexists(output):
            require(len(completed) == SIZE, "Existing seal lacks a complete journal")
        finish_rows(rows, intents, completed, journal, snapshot, protocol, threads)
        result = {
            **registration, "native_calls": SIZE, "answer_token_ids": {"N": 1078, "Y": 1089},
            "training": False, "started_utc": saved["started_utc"], "sealed_utc": completed[-1]["committed_utc"],
            "load_s": round(math.fsum(item["load_s"] for item in completed), 6),
            "rows": [item["forecast"] for item in completed],
        }
        if os.path.lexists(output):
            require(canonical(read_record(output)) == canonical(result), "Existing seal differs from the verified journal")
        else:
            publish(output, result)


SCHEDULE_FIELDS = {"ordinal", "organizer_ordinal", "call_ordinal", "shard", "release_sequence", "source_sha256",
                   "case_sha256", "row_sha256"}
STREAM_INTENT_KEYS = REFERENCES | SCHEDULE_FIELDS | {"prompt_sha256", "registration_sha256"}


def digest_string(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def stream_state(journal, roster, registration_sha, protocol):
    previous = {}
    call_order = []
    for i, entry in enumerate(roster):
        intent_path, done_path = row_paths(journal, i)
        if not os.path.lexists(intent_path) and not os.path.lexists(done_path):
            continue
        require(os.path.lexists(intent_path), "Completion without a native call intent")
        intent = read_record(intent_path)
        require(exact_keys(intent, STREAM_INTENT_KEYS) and intent["registration_sha256"] == registration_sha
                and intent["ordinal"] == i and intent["organizer_ordinal"] == entry["ordinal"]
                and intent["id"] == entry["id"] and intent["pdf_sha256"] == entry["pdf_sha256"]
                and intent["shard"] == entry["shard"] and type(intent["call_ordinal"]) is int
                and type(intent["release_sequence"]) is int and 0 <= intent["release_sequence"] <= 18
                and all(digest_string(intent[k]) for k in ("source_sha256", "case_sha256", "row_sha256")),
                "Recovered native intent differs from the registered source or schedule")
        require(os.path.lexists(done_path), "Ambiguous native call intent prevents replay")
        previous[i] = (intent, checked_completion(read_record(done_path), intent, protocol))
        call_order.append(intent["call_ordinal"])
    require(sorted(call_order) == list(range(len(previous))), "Invalid recovered native call order")
    return previous


def remaining_seconds(deadline):
    remaining = deadline - time()
    require(remaining > 0, "Registered native execution deadline reached")
    return remaining


class StreamRun:
    def __init__(self, roster, state, registered, journal, snapshot, protocol, threads, deadline):
        self.roster = roster
        self.state = state
        self.registered = registered
        self.journal = journal
        self.snapshot = snapshot
        self.protocol = protocol
        self.threads = threads
        self.deadline = deadline
        self.native = None
        self.load_s = 0

    def load(self):
        if self.native is None:
            remaining_seconds(self.deadline)
            started = monotonic()
            self.native = NativeModel(self.snapshot, "cpu-bf16", self.threads)
            self.load_s = round(monotonic() - started, 6)
            require(answer_ids(self.native.tokenizer, self.protocol) == ANSWER_IDS, "Different native answer token IDs")

    def attest(self, index, row, witness):
        entry = self.roster[index]
        require(digest_string(witness) and row["id"] == entry["id"] and row["pdf_sha256"] == entry["pdf_sha256"]
                and fingerprint(row["extraction"]) == row["extraction_sha256"]
                and fingerprint(row["ledger"]) == row["flags_sha256"], "Different attested source row")
        expected = expected_intent(index, row, self.protocol, self.registered)
        return {**expected, "organizer_ordinal": entry["ordinal"], "shard": entry["shard"],
                "row_sha256": fingerprint(row), "case_sha256": witness}

    def consume(self, index, row, attestation, sequence, source_digest):
        prior = self.state.get(index)
        if prior is not None:
            intent = prior[0]
            require(all(intent[k] == v for k, v in attestation.items()), "Committed row differs from the source")
            if sequence:
                require(intent["release_sequence"] == sequence and intent["source_sha256"] == source_digest,
                        "Committed row belongs to a different shard envelope")
            elif intent["release_sequence"] == 0:
                require(intent["source_sha256"] == source_digest, "Committed row belongs to a different final binding")
            return
        self.load()
        remaining_seconds(self.deadline)
        intent = {**attestation, "call_ordinal": len(self.state), "release_sequence": sequence,
                  "source_sha256": source_digest}
        intent_path, done_path = row_paths(self.journal, index)
        publish(intent_path, intent)
        forecast = generate_one(self.native, row, self.protocol, ANSWER_IDS)
        verify_forecast(forecast, intent, self.protocol)
        completion = {"intent_sha256": fingerprint(intent), "forecast": forecast,
                      "load_s": self.load_s, "committed_utc": utc()}
        completion["completion_sha256"] = fingerprint(completion)
        publish(done_path, completion)
        self.load_s = 0
        self.state[index] = (intent, completion)

    def shard(self, rows, witnesses, shard, sequence, digest):
        expected = [i for i, entry in enumerate(self.roster) if entry["shard"] == shard]
        require(type(shard) is int and 0 <= shard < 18 and digest_string(digest) and expected
                and len(rows) == len(witnesses) == len(expected), "Different registered shard membership")
        attested = [self.attest(i, row, witness) for i, row, witness in zip(expected, rows, witnesses, strict=True)]
        for i, row, attestation in zip(expected, rows, attested, strict=True):
            self.consume(i, row, attestation, sequence, digest)

    def final(self, rows, witnesses, binding_digest):
        require(len(rows) == len(witnesses) == len(self.roster), "Incomplete final focused source")
        attested = [self.attest(i, row, witness) for i, (row, witness) in enumerate(zip(rows, witnesses, strict=True))]
        # Reconcile every previously dispatched row before authorizing another call from the final packet.
        for i in self.state:
            self.consume(i, rows[i], attested[i], 0, binding_digest)
        for i, (row, attestation) in enumerate(zip(rows, attested, strict=True)):
            self.consume(i, row, attestation, 0, binding_digest)


def verify_prior_shards(native, inbox, roster, initial_digest):
    early = {}
    for index, (intent, _) in native.state.items():
        if intent["release_sequence"]:
            early.setdefault(intent["release_sequence"], []).append(index)
    previous = initial_digest
    seen = set()
    for sequence in range(1, max(early, default=0) + 1):
        piece = next_piece(inbox, sequence, previous, roster, initial_digest)
        if piece is None:
            return False
        rows, witnesses, shard, previous = piece
        require(shard not in seen, "Repeated recovered source shard")
        seen.add(shard)
        available = {row["id"]: (row, witness) for row, witness in zip(rows, witnesses, strict=True)}
        for i in early.get(sequence, []):
            require(roster[i]["id"] in available and roster[i]["shard"] == shard,
                    "Recovered source shard differs from the native journal")
            row, witness = available[roster[i]["id"]]
            native.consume(i, row, native.attest(i, row, witness), sequence, previous)
    return True


def stream_registration(initial_digest, protocol, threads):
    from decision_batch import __file__ as native_source
    require(sha256(Path(native_source).read_bytes()).hexdigest() == NATIVE_RUNNER_SHA
            and (protocol["model"], protocol["revision"], protocol["checkpoint_manifest_sha256"])
            == (MODEL, REVISION, MANIFEST_SHA) and threads == protocol["threads"] == 24
            and protocol["max_new_tokens"] == 1, "Different native model, checkpoint or CPU configuration")
    return {"schema": 1, "run_id": RUN_ID, "initial_sha256": initial_digest, "vm_id_sha256": vm_id_hash(),
            "runner_sha256": sha256(Path(__file__).read_bytes()).hexdigest(), "native_runner_sha256": NATIVE_RUNNER_SHA,
            "protocol_sha256": PROTOCOL_SHA, "checkpoint_manifest_sha256": MANIFEST_SHA, "threads": threads,
            "model": MODEL, "revision": REVISION, "image": protocol["image"], "profile": "cpu-bf16"}


def stream(initial_path, initial_digest, inbox, expiry, output, journal, snapshot, protocol_path, threads):
    require(digest_string(initial_digest), "Invalid initial registration digest")
    cutoff = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
    require(cutoff.utcoffset() is not None and cutoff.utcoffset().total_seconds() == 0, "Expected UTC expiry")
    deadline = cutoff.timestamp()
    remaining_seconds(deadline)
    _, roster = open_initial(initial_path, initial_digest)
    require(len(roster) == SIZE and len({entry["id"] for entry in roster}) == SIZE
            and [entry["split_ordinal"] for entry in roster] == list(range(SIZE)), "Invalid immutable test roster")
    protocol = read_bound(protocol_path, PROTOCOL_SHA)
    registration = stream_registration(initial_digest, protocol, threads)
    registration["expires_utc"] = cutoff.isoformat()
    require(journal.name == "journal" and journal.parent.resolve() == output.parent.resolve()
            and output.name != journal.name, "Expected a single journal beside the seal")
    with locked(journal):
        saved = register(journal, registration)
        registered = fingerprint(saved)
        state = stream_state(journal, roster, registered, protocol)
        require(not os.path.lexists(output) or len(state) == SIZE, "Existing seal lacks a complete journal")
        native = StreamRun(roster, state, registered, journal, snapshot, protocol, threads, deadline)
        while not verify_prior_shards(native, inbox, roster, initial_digest):
            sleep(min(3, remaining_seconds(deadline)))
        previous_hash, sequence, seen_shards = initial_digest, 1, set()
        closure_path = journal / "final-registration.json"
        while True:
            remaining_seconds(deadline)
            full = full_ready(inbox, initial_digest)
            if full is not None:
                packet, binding, binding_digest, witnesses = full
                result = registration_for(packet, binding, binding_digest, protocol, threads)
                require(result["vm_id_sha256"] == registration["vm_id_sha256"], "Changed live VM")
                closure = {"registration_sha256": registered, "initial_sha256": initial_digest,
                           "binding_sha256": binding_digest, "input_sha256": binding["input_sha256"]}
                if os.path.lexists(closure_path):
                    require(canonical(read_record(closure_path)) == canonical(closure), "Different final binding")
                else:
                    publish(closure_path, closure)
                if not verify_prior_shards(native, inbox, roster, initial_digest):
                    sleep(min(3, remaining_seconds(deadline)))
                    continue
                native.final(packet["rows"], witnesses, binding_digest)
                require(len(state) == SIZE, "Incomplete focused native forecasts")
                break
            if os.path.lexists(closure_path):
                # A previously accepted final registration supersedes all shard scheduling.
                sleep(min(3, remaining_seconds(deadline)))
                continue
            piece = (next_piece(inbox, sequence, previous_hash, roster, initial_digest) if sequence <= 18 else None)
            if piece is None:
                sleep(min(3, remaining_seconds(deadline)))
                continue
            rows, witnesses, shard, envelope = piece
            require(shard not in seen_shards, "Repeated shard in positive source schedule")
            # A final release that arrives during initial weight loading takes precedence over any early calls.
            if not state and native.native is None:
                native.load()
                if full_ready(inbox, initial_digest) is not None:
                    continue
            native.shard(rows, witnesses, shard, sequence, envelope)
            seen_shards.add(shard)
            sequence += 1
            previous_hash = envelope
        schedule = sorted(({k: intent[k] for k in SCHEDULE_FIELDS} for intent, _ in state.values()),
                          key=lambda item: item["call_ordinal"])
        ordered = [state[i][1] for i in range(SIZE)]
        last = state[schedule[-1]["ordinal"]][1]
        result.update({"initial_sha256": initial_digest, "expires_utc": registration["expires_utc"], "native_calls": SIZE, "answer_token_ids": {"N": 1078, "Y": 1089},
                       "training": False, "started_utc": saved["started_utc"], "sealed_utc": last["committed_utc"],
                       "load_s": round(math.fsum(item["load_s"] for item in ordered), 6),
                       "execution_schedule": schedule, "execution_schedule_sha256": fingerprint(schedule),
                       "rows": [item["forecast"] for item in ordered]})
        if os.path.lexists(output):
            require(canonical(read_record(output)) == canonical(result), "Existing seal differs from the verified journal")
        else:
            publish(output, result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("output", "journal", "snapshot", "protocol"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("input", "binding", "initial", "inbox"):
        parser.add_argument("--" + key, type=Path)
    for key in ("binding-sha256", "initial-sha256", "expires-utc"):
        parser.add_argument("--" + key)
    parser.add_argument("--threads", type=int, required=True)
    args = parser.parse_args()
    eager = (args.input, args.binding, args.binding_sha256)
    incremental = (args.initial, args.initial_sha256, args.inbox, args.expires_utc)
    common = (args.output, args.journal, args.snapshot, args.protocol, args.threads)
    if all(eager) and not any(incremental):
        run(*eager, *common)
    elif all(incremental) and not any(eager):
        stream(*incremental, *common)
    else:
        parser.error("Choose either the complete registered input or the complete initial streaming registration")


if __name__ == "__main__":
    main()
