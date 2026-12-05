# Historical 24-invoice operator

This transport serves the registered focused-extraction study in the event's private Sweden Central Azure environment. It uses the pinned 70B BF16 service, the blinded projection of 24 historical cases, and one native answer token per case. The full study registration binds the input, protocol, evaluating program and cost controls.

Run the controller from the event project root with the authenticated team Azure CLI. Obtain the expected registration SHA-256 from the independent registration owner. The live infrastructure owner verifies the new VM generation, winning route for the private exchange, active supervisor and generation deadline before authorizing dispatch.

```sh
operator=project/foster-ai/models/foster-ai-apertus-70B-model/operator/historical_control.py
study=tmp/foster-70b-historical24-20261205
run=fa366b70-c913-40b7-8fe0-dccb81579bd8
: "${REGISTERED_SHA256:?Use the SHA-256 supplied by the registration owner}"
python3 -B "$operator" start --scratch "$study" --run-id "$run" \
  --input "$study/inputs/input.json" --registration-sha256 "$REGISTERED_SHA256"
```

The controller uploads the blinded packet once. Its original ETag, run ID, registration hash and VM generation must match the guest's conditional read. The guest verifies an active VM-local timer scheduled five to six seconds before the supervisor's registered UTC deadline. The timer terminates the fixed model and staging processes. The VM stages the private model mirror, checks the remaining time, and invokes the historical runner in a network-disabled container. A persistent marker precedes the first inference. Following an uncertain dispatch acknowledgment, inspect the existing unit and receipts for this UUID before taking further action.

When the private result is available, use the same arguments with the `collect` action. The controller verifies each forecast and its source row, saves the original forecast bytes in `$study/$run/sealed.json`, and records the input and result ETags and the outer and inner hashes in `$study/$run/transport.json`. Give those paths and hashes to the independent scorer. Release the VM to its infrastructure owner as soon as readback is verified.

After the scoring owner explicitly releases the private input and result, use the same arguments with the `cleanup` action. It conditionally deletes those two versions and checks their absence. The sealed local files remain available to the team.
