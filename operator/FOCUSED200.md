# Operating the focused 200-invoice batch

The campaign binds one private Sweden Central Azure VM, one immutable organizer roster and one BF16 `swiss-ai/Apertus-v1.5-70B` decision per test invoice. The model receives the frozen printed extraction and issue-date ledger for each invoice. The final seal contains 200 decisions in the organizer’s global order. This runbook ends at transfer to the independent candidate validator and cleanup of the model exchange.

## Dispatch

Use the authenticated team Azure CLI from the **event project root**. The registration owner supplies the SHA-256 of `$study/registration.json`. The infrastructure owner supplies the live VM generation, matching route proof and dispatch authorization. The controller verifies `infra/started.json`, `infra/route-verified.json`, `infra/ready.json`, the supervisor heartbeat and the active deadline against that registration. The batch operator alone runs the transfer commands.

Set `REGISTERED_SHA256` to the digest received from the registration owner. Run the setup below once in the operator shell.

```sh
study=tmp/foster-70b-focused200-20261205
run=6e5e80c1-b753-4875-909e-bea168740a35
controller=project/foster-ai/models/foster-ai-apertus-70B-model/operator/focused200_control.py
inbox="$study/inputs/inbox"
: "${REGISTERED_SHA256:?Set the digest supplied by the registration owner}"

focused() {
  python3 -B "$controller" "$@" --scratch "$study" --input "$inbox/initial.json" \
    --run-id "$run" --registration-sha256 "$REGISTERED_SHA256"
}
```

This campaign uses `mode=stream` throughout, including when the entire focused source is available before generation. After the infrastructure handoff, start the registered guest once.

```sh
focused start
```

The controller publishes `initial.json` with create-only semantics, records its first Azure ETag, and requests the guest unit on the verified VM. The guest stages the checkpoint once, enforces its registered UTC cutoff, and starts the native model in a network-disabled container. The host relay reads only the fixed campaign objects using the VM’s managed identity. It binds reads to the original ETags, the VM generation, the registration and the content hashes. An uncertain dispatch acknowledgment calls for checking the existing `foster-apertus70-focused200.service`, `$study/$run/submitted.json` and its guest dispatch marker before any recovery on the same VM.

## Supply the focused source

The source owner supplies each accepted release’s **outer manifest SHA-256** independently. The publisher prepares local documents in `$inbox`. The controller verifies those documents against the named release before uploading them. The source-owner digest is a different commitment from the hash of a projected group or its Azure ETag.

**While the full source is pending**, the operator can feed each positively released test shard as it becomes available. Set `SEQUENCE` to the next publication sequence, beginning at `1`, and `SHARD_OUTER_SHA256` to that shard’s source-owner digest. For example, sequence `1` uses local `$inbox/0001.json`. The custody sequence runs from 1 through at most 18. The producer’s shard number runs from 0 through 17 and is bound inside that document. Each publication commits to the preceding one.

```sh
focused feed --sequence "${SEQUENCE:?Set the next publication sequence}" \
  --owner-sha256 "${SHARD_OUTER_SHA256:?Set the accepted shard manifest SHA-256}"
```

**When the complete focused source is available**, obtain its full outer manifest SHA-256 and the publisher’s `input.json`, `binding.json` and `final.json` in `$inbox`. Finalize immediately. If the full source was ready at dispatch, the sequence is `start` followed by `finalize`, with zero early feeds.

```sh
focused finalize --owner-sha256 "${FULL_OUTER_SHA256:?Set the accepted full manifest SHA-256}"
```

The controller verifies the complete source, publishes the full input and binding, and then publishes the terminal marker. The relay reconciles earlier shards against the final case commitments. Each early shard uses organizer order within that shard. Once the final packet arrives, the runner completes the remaining invoices in global order. It records the actual execution order separately from the final output order.

Each call has a durable intent and completion record in the native journal, bound to the original VM. Recovery reuses verified completed calls. An intent without a matching completion leaves that call’s outcome ambiguous and stops recovery. A missed cutoff or incomplete seal goes to the campaign owner as an incomplete run.

## Collect, hand off and close

Once the private result is available, collect it with the same stream enrollment.

```sh
focused collect
```

Successful collection writes `$study/$run/sealed.json` and `$study/$run/transport.json`. The controller checks both the outer and inner hashes, the original source and result ETags, the native model and deadline, the source witnesses, and one constrained token for each of 200 unique test invoices. Notify the infrastructure owner immediately after verified collection so the VM can retire independently of the downstream readers.

Give the independent validator the two private paths, their SHA-256 digests and the full input, binding and result ETags from `transport.json`. The validator checks the focused extraction bytes, dispositions and official CSV order. Give the elected tokenizer operator the full input and binding Blob keys, exact byte lengths, SHA-256 digests and first ETags. Retain the exchange objects until both consumers confirm their authenticated reads. Share aggregate counts and hashes outside the private workspace.

After those confirmations, close the registered transfer.

```sh
focused cleanup
```

The controller conditionally deletes the registered initial object, published groups, terminal marker, input, binding and result by their original ETags. It verifies their absence and writes `$study/$run/closed.json`. The private workspace retains the local source, seal and transport receipts. Infrastructure closure is tracked separately in `$study/infra/cleanup-verified.json` and `$study/infra/work/independent-zero.json`.
