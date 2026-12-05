"""Keep the original Azure versions of the registered focused200 stream objects."""

import os
from datetime import timedelta
from uuid import UUID

import decision_control as base
import focused200_control as host


CHUNKS = tuple(f"chunk{n:04d}" for n in range(1, 19))
KINDS = ("initial", *CHUNKS, "final")
LIMIT = 2 * 1024**2


def key(kind):
    host.require(kind in KINDS, "Unknown focused stream object.")
    if kind == "initial":
        return host.PREFIX + "initial.json"
    name = kind.removeprefix("chunk")
    return host.PREFIX + f"stream/{name}.json"


def metadata(kind, body_sha, current):
    host.require(kind in KINDS and host.digest(body_sha) and host.digest(current.get("initial_sha256"))
                 and host.digest(current.get("registration_sha256")) and current.get("run_id") == host.RUN
                 and current.get("dataset_id") == host.STUDY and type(current.get("vm_id")) is str,
                 "Unexpected focused stream binding.")
    try:
        instance = UUID(current["vm_id"])
    except ValueError as exc:
        raise base.OperatorError("Invalid focused stream VM identity.") from exc
    host.require(instance.int and str(instance) == current["vm_id"]
                 and (kind != "initial" or body_sha == current["initial_sha256"]),
                 "Stream generation or initial object changed.")
    return {"runid": host.RUN, "vmid": current["vm_id"], "datasetid": host.STUDY,
            "registrationsha256": current["registration_sha256"], "initialsha256": current["initial_sha256"],
            "bodysha256": body_sha, "kind": kind}


def version_file(dest, kind):
    host.require(kind in KINDS, "Unknown stream version.")
    return dest / f"stream-{kind}-version.json"


def saved(kind, dest, current):
    path = version_file(dest, kind)
    host.require(not path.is_symlink(), "Invalid stream version receipt path.")
    if not path.exists():
        return None
    raw = host.bounded(path, 4096)
    value = base.parsed(raw)
    host.require(isinstance(value, dict) and host.digest(value.get("bodysha256")),
                 "Malformed stream version receipt.")
    meta = metadata(kind, value["bodysha256"], current)
    original = host.etag(value.get("etag"))
    host.require(base.encoded(dict(meta, etag=original)) == raw, "Local stream version binding changed.")
    return {"kind": kind, "body_sha256": value["bodysha256"], "etag": original}


def history(dest, current):
    records = []
    for kind in KINDS:
        entry = saved(kind, dest, current)
        if entry is None:
            continue
        if kind != "final":
            host.require(kind == KINDS[len(records)], "Stream version history has a gap.")
        else:
            host.require(records and records[0]["kind"] == "initial", "Missing original stream registration.")
        records.append(entry)
    return records


def _observe(kind, current, dest, work, expected_raw=None):
    name = key(kind)
    original = saved(kind, dest, current)
    if original is None:
        host.require(base.blob("exists", name, "--query", "exists") is False,
                     "Private stream object lacks its first-upload ETag.")
        return None
    version = host.fetch(name, work, LIMIT)
    if version is None:
        return None
    raw, actual_etag = version
    actual_sha = base.sha(raw)
    props = base.blob("show", name, "--query", "{metadata:metadata,etag:properties.etag}")
    host.require(actual_sha == original["body_sha256"] and (expected_raw is None or raw == expected_raw)
                 and host.etag(props["etag"]) == host.etag(actual_etag) == original["etag"]
                 and props["metadata"] == metadata(kind, actual_sha, current),
                 "First stream ETag, metadata or content changed.")
    return original


def observe(kind, current, dest, work):
    return _observe(kind, current, dest, work)


def publish(kind, raw, registered_or_owner_sha, current, dest, work):
    """Publish bytes after the caller verifies their anchored source and projection."""
    name = key(kind)
    meta = metadata(kind, registered_or_owner_sha, current)
    host.require(type(raw) is bytes and 0 < len(raw) <= LIMIT and base.sha(raw) == registered_or_owner_sha,
                 "Private stream bytes differ from the approved projection.")
    records = history(dest, current)
    existing = next((r for r in records if r["kind"] == kind), None)
    if existing is not None:
        host.require(existing["body_sha256"] == registered_or_owner_sha, "Cannot replace a published stream object.")
    else:
        host.require(not records or records[-1]["kind"] != "final", "The focused stream is already finalized.")
        host.require((kind == "final" and records) or (len(records) < len(KINDS) and KINDS[len(records)] == kind),
                     "Publish only the next stream object.")
    observed = _observe(kind, current, dest, work, raw)
    if observed:
        return observed
    host.require(existing is None, "The original private stream version disappeared.")
    upload = work / f"upload-{kind}.json"
    upload.write_bytes(raw)
    created = host.etag(base.blob("upload", name, "--file", str(upload), "--if-none-match", "*", "--overwrite", "false",
                                  "--metadata", *(f"{k}={v}" for k, v in meta.items()), "--content-type",
                                  "application/json", "--no-progress", "--query", "etag"))
    base.immutable(version_file(dest, kind), base.encoded(dict(meta, etag=created)))
    # Keep the first ETag even if a later conditional read is interrupted.
    directory = os.open(dest, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    observed = _observe(kind, current, dest, work, raw)
    host.require(observed is not None and observed["etag"] == created, "Private stream upload readback failed.")
    return observed


def verify_receipts(outer, dest, current):
    records = history(dest, current)
    host.require(len(records) >= 2 and records[0]["kind"] == "initial" and records[-1]["kind"] == "final",
                 "Guest completion requires the original initial and final stream versions.")
    host.require(outer.get("initial_sha256") == records[0]["body_sha256"]
                 and outer.get("initial_etag") == records[0]["etag"]
                 and outer.get("prefix_receipts") == records[1:], "Guest stream versions differ from the original uploads.")
    return records


def verify_schedule(seal, current, roster, packet, cases, pieces):
    """Reconstruct actual early calls and the official-order remainder from independent source material."""
    rows, forecasts, schedule = packet["rows"], seal["rows"], seal["execution_schedule"]
    cutoff = (host.historical.utc(current["stop_at_utc"]) - timedelta(seconds=5)).replace(microsecond=0)
    host.require(all(type(seq) is list and len(seq) == 200 for seq in (roster, rows, cases, forecasts, schedule))
                 and type(pieces) is list and len(pieces) <= len(CHUNKS) and all(host.digest(v) for v in cases)
                 and len(set(cases)) == 200 and seal.get("ordered_case_witnesses_sha256") == host.fingerprint(cases),
                 "Focused schedule is missing registered rows or case witnesses.")
    host.require(packet.get("run_id") == seal.get("run_id") == current.get("run_id") == host.RUN
                 and seal.get("input_sha256") == current["input_sha256"] == host.fingerprint(packet)
                 and host.digest(current["binding_sha256"]) and seal.get("binding_sha256") == current["binding_sha256"]
                 and host.digest(current["initial_sha256"]) and seal.get("initial_sha256") == current["initial_sha256"]
                 and seal.get("vm_id_sha256") == host.fingerprint(current["vm_id"])
                 and seal.get("expires_utc") == current.get("guest_cutoff_utc", cutoff.isoformat()) == cutoff.isoformat(),
                 "Native schedule belongs to a different input, VM, registration or deadline.")
    by_shard = [[] for _ in range(len(CHUNKS))]
    for i, (member, row, forecast) in enumerate(zip(roster, rows, forecasts, strict=True)):
        ordinal, shard = member["ordinal"], member["shard"]
        host.require(type(ordinal) is int and 0 <= ordinal < 208 and type(shard) is int and shard == ordinal % 18
                     and type(member["split_ordinal"]) is int and member["split_ordinal"] == i
                     and type(member["id"]) is str and member["id"] == row["id"]
                     and host.digest(member["pdf_sha256"]) and member["pdf_sha256"] == row["pdf_sha256"]
                     and all(forecast[k] == row[k] for k in host.REFERENCES), "Sealed row differs from organizer roster.")
        by_shard[shard].append(i)
    host.require(len({r["id"] for r in roster}) == len({r["ordinal"] for r in roster}) == 200,
                 "Organizer roster repeats an invoice or original ordinal.")
    eligible = []
    seen = set()
    for sequence, piece in enumerate(pieces, start=1):
        shard, source = piece["shard"], piece["body_sha256"]
        host.require(type(shard) is int and 0 <= shard < len(CHUNKS) and shard not in seen and host.digest(source),
                     "Invalid or repeated positive shard source.")
        seen.add(shard)
        indices = by_shard[shard]
        host.require(indices and type(piece["rows"]) is list and type(piece["cases"]) is list
                     and len(indices) == len(piece["rows"]) == len(piece["cases"]), "Incomplete positive shard.")
        for i, row, witness in zip(indices, piece["rows"], piece["cases"], strict=True):
            host.require(host.canonical(row) == host.canonical(rows[i]) and witness == cases[i],
                         "Published shard differs from the final focused source.")
            eligible.append((i, sequence, source))
    host.require(all(type(item) is dict and type(item.get("release_sequence")) is int
                     and 0 <= item["release_sequence"] <= len(pieces) for item in schedule),
                 "Unexpected release sequence in native call schedule.")
    # The runner checks the final marker before each group. A clean same-VM
    # recovery can complete the remaining rows after a partially completed group.
    first_final = next((j for j, item in enumerate(schedule) if item["release_sequence"] == 0), len(schedule))
    host.require(first_final <= len(eligible), "Native calls claim a shard that was never published.")
    order = eligible[:first_final]
    used = {i for i, _, _ in order}
    order.extend((i, 0, current["binding_sha256"]) for i in range(len(rows)) if i not in used)
    expected = [{"ordinal": i, "organizer_ordinal": roster[i]["ordinal"], "call_ordinal": call,
                 "shard": roster[i]["shard"], "release_sequence": sequence, "source_sha256": source,
                 "case_sha256": cases[i], "row_sha256": host.fingerprint(rows[i])}
                for call, (i, sequence, source) in enumerate(order)]
    schedule_sha = host.fingerprint(expected)
    host.require(host.canonical(schedule) == host.canonical(expected) and seal.get("execution_schedule_sha256") == schedule_sha,
                 "Sealed call order or native source witnesses differ from the registered releases.")
    return schedule_sha


def cleanup_versions(current, dest, work):
    """Verify all expected remote objects before removing any pinned version."""
    originals = []
    for kind in KINDS:
        verified = observe(kind, current, dest, work)
        if verified is not None:
            originals.append(verified)
    for receipt in originals:
        base.blob("delete", key(receipt["kind"]), "--if-match", receipt["etag"], "--query", "null")
    for kind in KINDS:
        host.require(base.blob("exists", key(kind), "--query", "exists") is False,
                     "Private stream cleanup could not confirm absence.")
    return [r["kind"] for r in originals]
