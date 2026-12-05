"""Publish and verify immutable test-shard groups for the registered 200-invoice run."""

import argparse
from hashlib import sha256
from pathlib import Path

import focused200_inputs as inputs
from decision_inputs import canonical, checked_packet, exact_keys, fingerprint, require


def initial_fields():
    fixed = inputs.fixed_binding()
    return {k: fixed[k] for k in ("schema", "run_id", "scope", "source_release_sha256", "plan_sha256",
                                   "organizer_manifest_sha256", "organizer_template_sha256", "ledger_sha256",
                                   "inference_protocol_sha256", "model_descriptor_sha256")} | {
        "roster_sha256": inputs.ROSTER_SHA, "roster_receipt_sha256": inputs.ROSTER_RECEIPT,
        "source_authorization_sha256": inputs.SOURCE_APPROVAL_SHA256, "source_emitter_sha256": inputs.EMITTER}


def build_initial(roster_raw):
    return {**initial_fields(), "roster": inputs.validate_roster(roster_raw)}


def open_initial(path, initial_sha):
    initial = checked_packet(inputs.read_small(path), initial_sha)
    fixed = initial_fields()
    require(exact_keys(initial, set(fixed) | {"roster"})
            and all(type(initial[k]) is type(v) and initial[k] == v for k, v in fixed.items()),
            "Foreign initial organizer or model registration")
    roster = inputs.validate_roster(canonical(initial["roster"]))
    return initial, roster


def sequence_link(sequence, previous_sha, initial_sha):
    require(type(sequence) is int and 1 <= sequence <= inputs.SHARDS
            and inputs.is_sha(previous_sha) and inputs.is_sha(initial_sha)
            and ((sequence == 1) == (previous_sha == initial_sha)), "Invalid focused publication chain")


def shard_number(shard):
    require(type(shard) is int and 0 <= shard < inputs.SHARDS, "Invalid focused source shard")


def typed_control_reference(outer):
    # Only the custodian's aggregate control count and two opaque hashes can accompany a test shard.
    ref = outer["splits"]["train"]
    require(exact_keys(ref, {"count", "manifest_sha256", "packet_sha256"}) and type(ref["count"]) is int
            and ref["count"] == outer["count"] - outer["splits"]["test"]["count"] >= 0
            and inputs.is_sha(ref["manifest_sha256"]) and inputs.is_sha(ref["packet_sha256"]),
            "Unexpected control metadata in focused export")


def build_piece(outer_raw, outer_sha, load_object, roster, initial_sha, previous_sha, sequence, shard):
    sequence_link(sequence, previous_sha, initial_sha)
    shard_number(shard)
    fetched = {}

    def fetch(key):
        raw = load_object(key)
        fetched[key] = raw
        return raw

    outer, index, _ = inputs.verified_split(outer_raw, outer_sha, fetch, roster, shard=shard)
    typed_control_reference(outer)
    ref = outer["splits"]["test"]
    packet = checked_packet(fetched[ref["packet_sha256"]], ref["packet_sha256"])
    return {"schema": 1, "run_id": inputs.RUN_ID, "sequence": sequence, "initial_sha256": initial_sha,
            "previous_sha256": previous_sha, "shard": shard, "source_outer_sha256": outer_sha,
            "outer": outer, "index": index, "packet": packet}


def optional_file(path):
    """A missing atomic publication is expected while the host waits for accepted sources."""
    require(not path.is_symlink(), "Unexpected symlink in focused inbox")
    try:
        return inputs.read_small(path)
    except FileNotFoundError:
        return None


def next_piece(inbox, sequence, previous_hash, roster, initial_hash):
    """Read the next host-authenticated group from the native worker's read-only inbox."""
    sequence_link(sequence, previous_hash, initial_hash)
    raw = optional_file(Path(inbox) / f"{sequence:04}.json")
    if raw is None:
        return None
    digest = sha256(raw).hexdigest()
    piece = checked_packet(raw, digest)
    require(exact_keys(piece, {"schema", "run_id", "sequence", "initial_sha256", "previous_sha256", "shard",
                               "source_outer_sha256", "outer", "index", "packet"})
            and type(piece["schema"]) is int and piece["schema"] == 1 and piece["run_id"] == inputs.RUN_ID
            and type(piece["sequence"]) is int and piece["sequence"] == sequence and piece["initial_sha256"] == initial_hash
            and piece["previous_sha256"] == previous_hash and inputs.is_sha(piece["source_outer_sha256"]),
            "Wrong focused publication chain")
    shard = piece["shard"]
    shard_number(shard)
    parts = {fingerprint(piece[k]): canonical(piece[k]) for k in ("index", "packet")}

    def fetch(key):
        require(key in parts, "Missing authenticated test component")
        return parts[key]

    outer, index, rows = inputs.verified_split(canonical(piece["outer"]), piece["source_outer_sha256"],
                                               fetch, roster, shard=shard)
    typed_control_reference(outer)
    require(outer["splits"]["test"]["manifest_sha256"] == fingerprint(piece["index"])
            and outer["splits"]["test"]["packet_sha256"] == fingerprint(piece["packet"]),
            "Mislabeled focused group component")
    return rows, [w["case_sha256"] for w in index["rows"]], shard, digest


def full_ready(inbox, initial_sha):
    directory = Path(inbox)
    raw = optional_file(directory / "final.json")
    if raw is None:
        return None
    marker = checked_packet(raw, sha256(raw).hexdigest())
    require(exact_keys(marker, {"schema", "run_id", "initial_sha256", "input_sha256", "binding_sha256", "case_sha256"})
            and type(marker["schema"]) is int and marker["schema"] == 1 and marker["run_id"] == inputs.RUN_ID
            and inputs.is_sha(initial_sha) and marker["initial_sha256"] == initial_sha
            and inputs.is_sha(marker["input_sha256"]) and inputs.is_sha(marker["binding_sha256"]),
            "Foreign final focused marker")
    cases = marker["case_sha256"]
    require(type(cases) is list and len(cases) == inputs.COUNT and all(inputs.is_sha(k) for k in cases)
            and len(set(cases)) == inputs.COUNT, "Invalid final focused case coverage")
    packet, binding = inputs.validated(directory / "input.json", directory / "binding.json", marker["binding_sha256"])
    require(binding["input_sha256"] == marker["input_sha256"]
            and binding["ordered_case_witnesses_sha256"] == fingerprint(cases),
            "Final focused marker differs from verified source")
    return packet, binding, marker["binding_sha256"], cases


def publish_final(export_dir, inbox, outer_sha, initial_sha):
    export_dir, inbox = Path(export_dir), Path(inbox)
    _, roster = open_initial(inbox / "initial.json", initial_sha)
    roster_raw = inputs.read_small(export_dir / "roster/test.json")
    require(canonical(roster) == roster_raw, "Changed organizer roster at final publication")
    source = inputs.read_small(export_dir / "full/manifest.json")
    fetched = {}

    def fetch(key):
        raw = inputs.read_small(export_dir / "objects" / key)
        fetched[key] = raw
        return raw

    packet, binding = inputs.build_final(source, outer_sha, fetch, roster_raw)
    index_sha = binding["source_test_manifest_sha256"]
    index = checked_packet(fetched[index_sha], index_sha)
    cases = [w["case_sha256"] for w in index["rows"]]
    marker = {"schema": 1, "run_id": inputs.RUN_ID, "initial_sha256": initial_sha,
              "input_sha256": fingerprint(packet), "binding_sha256": fingerprint(binding), "case_sha256": cases}
    inputs.write_once(inbox / "input.json", canonical(packet))
    inputs.write_once(inbox / "binding.json", canonical(binding))
    inputs.write_once(inbox / "final.json", canonical(marker))
    return marker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("initial", "piece", "final"):
        command = sub.add_parser(action)
        command.add_argument("--export-dir", required=True, type=Path)
        command.add_argument("--inbox", required=True, type=Path)
        if action in ("piece", "final"):
            command.add_argument("--initial-sha256", required=True)
            command.add_argument("--outer-sha256", required=True)
        if action == "piece":
            command.add_argument("--previous-sha256", required=True)
            command.add_argument("--sequence", required=True, type=int)
            command.add_argument("--shard", required=True, type=int)
    args = parser.parse_args()
    export, inbox = args.export_dir.resolve(strict=True), args.inbox.resolve(strict=True)
    require(inbox.is_dir() and not (inbox.stat().st_mode & 0o077), "Use a private publisher directory")
    if args.action == "initial":
        document = build_initial(inputs.read_small(export / "roster/test.json"))
        inputs.write_once(inbox / "initial.json", canonical(document))
    elif args.action == "piece":
        _, roster = open_initial(inbox / "initial.json", args.initial_sha256)
        sequence_link(args.sequence, args.previous_sha256, args.initial_sha256)
        shard_number(args.shard)
        if args.sequence > 1:
            prior = inputs.read_small(inbox / f"{args.sequence - 1:04}.json")
            require(sha256(prior).hexdigest() == args.previous_sha256, "Previous focused group has changed")
        source = inputs.read_small(export / "shards" / f"{args.shard:02}.json")
        document = build_piece(source, args.outer_sha256, lambda k: inputs.read_small(export / "objects" / k),
                               roster, args.initial_sha256, args.previous_sha256, args.sequence, args.shard)
        inputs.write_once(inbox / f"{args.sequence:04}.json", canonical(document))
    else:
        document = publish_final(export, inbox, args.outer_sha256, args.initial_sha256)
    print(fingerprint(document))


if __name__ == "__main__":
    main()
