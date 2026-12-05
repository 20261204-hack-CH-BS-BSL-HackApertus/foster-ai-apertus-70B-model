#!/usr/bin/env bash
# Exchange one stdin JSON request with the private Azure loopback service.
set -euo pipefail
umask 077

die() { echo "$*" >&2; exit 1; }
usage() {
  die "Usage: bash request.sh send|recover|cleanup GROUP VM ACCOUNT SCRATCH_DIR [REQUEST_ID]"
}

[[ $# -ge 5 && $# -le 6 ]] || usage
action=$1
group=$2
vm=$3
account=$4
case "$action" in
  send) [[ $# -eq 5 ]] || usage ;;
  recover|cleanup) [[ $# -eq 6 ]] || usage ;;
  *) usage ;;
esac
[[ "$group" == rg-20261204-hack-CH-BS-BSL-HackApertus && "$vm" == vm-apertus-70b-cpu ]] ||
  die "Choose the reviewed disposable 70B CPU VM"
[[ "$account" =~ ^[a-z0-9]{3,24}$ ]] || die "Invalid storage account"

root=$(pwd -P)
operator=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd "$operator/.." && pwd -P)
scratch=$(cd "$5" && pwd -P)
[[ "$repo" == "$root/"* && "$operator" == "$repo/"* && "$scratch" == "$root/tmp/"* ]] ||
  die "Run from the project root and use an existing scratch directory under tmp/"
work=$(mktemp -d "$scratch/http70-request.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

valid_uuid() {
  [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]
}

validate_storage() {
  az storage account show -g "$group" -n "$account" --query name --only-show-errors -o tsv |
    awk -v expected="$account" '$0 == expected { found=1 } END { exit !found }' ||
    die "Storage account is outside the event resource group"
}

validate_vm() {
  az identity show -g "$group" -n id-apertus-worker --only-show-errors -o json > "$work/identity.json"
  identity_id=$(jq -er '.id | ascii_downcase' "$work/identity.json")
  client=$(jq -er .clientId "$work/identity.json")
  [[ "$client" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
    die "Invalid managed identity client ID"
  az vm show -g "$group" -n "$vm" --only-show-errors -o json |
    jq -e --arg id "$identity_id" '
      .location == "swedencentral" and
      (.hardwareProfile.vmSize == "Standard_E48ds_v6" or .hardwareProfile.vmSize == "Standard_E32ds_v6") and
      .tags.project == "HackApertus-Basel" and .tags.purpose == "disposable-70b-cpu" and
      (.identity.userAssignedIdentities | keys | map(ascii_downcase) | index($id) != null)
    ' >/dev/null || die "VM identity, tags, region or size differ from the reviewed IaC"
}

validate_request() {
  python3 -c '
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
raw = path.read_bytes()
if not raw or len(raw) > 96 * 1024:
    raise SystemExit("Request must contain at most 96 KiB")
pairs = json.loads(raw.decode("utf-8"), object_pairs_hook=lambda rows: rows)
if not isinstance(pairs, list) or any(not isinstance(row, tuple) for row in pairs):
    raise SystemExit("Request must be a JSON object")
if len(dict(pairs)) != len(pairs):
    raise SystemExit("Request contains a duplicate key")
value = dict(pairs)
if value.get("model") != "swiss-ai/Apertus-v1.5-70B":
    raise SystemExit("Request must select the pinned 70B model")
if not isinstance(value.get("messages"), list) or not value["messages"]:
    raise SystemExit("Request requires at least one message")
' "$1"
}

blob_exists() {
  az storage blob exists --account-name "$account" --container-name exchange --auth-mode login --name "$1" --only-show-errors --query exists -o tsv
}

download_blob() {
  az storage blob download --account-name "$account" --container-name exchange --auth-mode login --name "$1" --file "$2" --overwrite true --no-progress --only-show-errors -o none
  chmod 0600 "$2"
}

delete_blob() {
  if [[ $(blob_exists "$1") == true ]]; then
    az storage blob delete --account-name "$account" --container-name exchange --auth-mode login --name "$1" --only-show-errors -o none
  fi
}

dispatch() {
  local request_id=$1 request_sha=$2 source digest script remote result
  source=$(realpath "$operator/exchange.py")
  [[ -f "$source" && "$source" == "$operator/"* ]] || die "Exchange source is outside its repository"
  digest=$(shasum -a 256 "$source" | awk '{print $1}')
  script="$work/dispatch.sh"
  remote=/run/apertus70-vm/http
  result="$work/run-command.txt"
  {
    echo "set -eu"
    echo "umask 077"
    echo "test -d '$remote' && test -f '$remote/infra_guest.py'"
    echo "exec 8>'$remote/request.lock'"
    echo "flock -x 8"
    echo "base64 -d > '$remote/exchange.py.gz.new' <<'FOSTER_EXCHANGE'"
    gzip -n -c "$source" | base64
    echo
    echo FOSTER_EXCHANGE
    echo "gzip -dc '$remote/exchange.py.gz.new' > '$remote/exchange.py.new'"
    echo "echo '$digest  $remote/exchange.py.new' | sha256sum -c - >/dev/null"
    echo "chmod 0444 '$remote/exchange.py.new'"
    echo "mv -f '$remote/exchange.py.new' '$remote/exchange.py'"
    echo "rm -f '$remote/exchange.py.gz.new'"
    printf "/usr/bin/python3 -u '%s/exchange.py' '%s' '%s' '%s' '%s'\n" "$remote" "$client" "$account" "$request_id" "$request_sha"
  } > "$script"
  if ! az vm run-command invoke -g "$group" -n "$vm" --command-id RunShellScript --scripts "@$script" --only-show-errors --query 'value[0].message' -o tsv > "$result"; then
    die "Private dispatch failed. Recover with request ID $request_id"
  fi
  grep -Fxq FOSTER_HTTP_EXCHANGE_READY "$result" ||
    die "Private service did not acknowledge request ID $request_id"
}

extract_response() {
  python3 -c '
import base64, hashlib, json, pathlib, sys, uuid
receipt = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
request_id = str(uuid.UUID(sys.argv[2]))
if request_id != sys.argv[2] or receipt.get("request_id") != request_id:
    raise SystemExit("Result request ID mismatch")
if sys.argv[3] and receipt.get("request_sha256") != sys.argv[3]:
    raise SystemExit("Result request digest mismatch")
response = receipt.get("response")
expected_image = "acrapertus8e27a79552.azurecr.io/foster/apertus-70b-service@sha256:d07ab85c743e650c7658db48ff3861a498e1f72ebab998b6edb72e5c9979676f"
if (receipt.get("model") != "swiss-ai/Apertus-v1.5-70B" or receipt.get("image") != expected_image
        or receipt.get("endpoint") != "/v1/chat/completions"):
    raise SystemExit("Result release identity mismatch")
if not isinstance(response, dict) or response.get("content_type") != "application/json":
    raise SystemExit("Invalid private HTTP result")
if type(response.get("http_status")) is not int or not 100 <= response["http_status"] <= 599:
    raise SystemExit("Invalid private HTTP status")
body = base64.b64decode(response["body_base64"], validate=True)
if hashlib.sha256(body).hexdigest() != response.get("body_sha256"):
    raise SystemExit("Result body digest mismatch")
json.loads(body)
pathlib.Path(sys.argv[4]).write_bytes(body)
print(response["http_status"])
' "$work/result.json" "$request_id" "$request_sha" "$work/response.json"
}

validate_storage
if [[ "$action" == send ]]; then
  validate_vm
  request_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
  valid_uuid "$request_id" || die "Failed to create a request UUID"
  echo "Private request ID: $request_id" >&2
  python3 -c '
import pathlib, sys
raw = sys.stdin.buffer.read(96 * 1024 + 1)
if not raw or len(raw) > 96 * 1024:
    raise SystemExit("Request must contain at most 96 KiB")
path = pathlib.Path(sys.argv[1])
path.write_bytes(raw)
path.chmod(0o600)
' "$work/request.json"
  validate_request "$work/request.json"
  request_sha=$(shasum -a 256 "$work/request.json" | awk '{print $1}')
  request_blob="selfhost/http70/requests/$request_id/request.json"
  result_blob="selfhost/http70/requests/$request_id/result.json"
  az storage blob upload --account-name "$account" --container-name exchange --auth-mode login --name "$request_blob" --file "$work/request.json" --if-none-match '*' --no-progress --only-show-errors -o none
  dispatch "$request_id" "$request_sha"
elif [[ "$action" == recover ]]; then
  request_id=$6
  valid_uuid "$request_id" || die "Invalid recovery request ID"
  echo "Recovering private request ID: $request_id" >&2
  request_blob="selfhost/http70/requests/$request_id/request.json"
  result_blob="selfhost/http70/requests/$request_id/result.json"
  request_sha=
  if [[ $(blob_exists "$request_blob") == true ]]; then
    download_blob "$request_blob" "$work/request.json"
    validate_request "$work/request.json"
    request_sha=$(shasum -a 256 "$work/request.json" | awk '{print $1}')
  fi
  if [[ $(blob_exists "$result_blob") != true ]]; then
    [[ -n "$request_sha" ]] || die "Private request and result are unavailable"
    validate_vm
    dispatch "$request_id" "$request_sha"
  fi
else
  request_id=$6
  valid_uuid "$request_id" || die "Invalid cleanup request ID"
  request_blob="selfhost/http70/requests/$request_id/request.json"
  result_blob="selfhost/http70/requests/$request_id/result.json"
  delete_blob "$request_blob"
  delete_blob "$result_blob"
  echo "Removed private exchange blobs for $request_id" >&2
  exit 0
fi

[[ $(blob_exists "$result_blob") == true ]] || die "Private result is unavailable for $request_id"
download_blob "$result_blob" "$work/result.json"
http_status=$(extract_response)
delete_blob "$request_blob"
if ! cat "$work/response.json"; then
  die "Response output failed. Recover with request ID $request_id"
fi
delete_blob "$result_blob"
echo "Private exchange removed for $request_id; HTTP status $http_status" >&2
[[ "$http_status" -ge 200 && "$http_status" -lt 300 ]]
