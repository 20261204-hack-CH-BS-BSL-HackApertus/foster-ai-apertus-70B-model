#!/usr/bin/env bash
# Dispatch the bounded guest through Azure Run Command from the project root.
set -euo pipefail
umask 077

die() { echo "$*" >&2; exit 1; }
[[ $# -eq 6 ]] || die "Usage: bash control.sh start|status|receipt|stop GROUP VM ACCOUNT IAC_CPU_DIR SCRATCH_DIR"
action=$1
group=$2
vm=$3
account=$4
case "$action" in start|status|receipt|stop) ;; *) die "Unrecognized action" ;; esac
[[ "$group" == rg-20261204-hack-CH-BS-BSL-HackApertus && "$vm" == vm-apertus-70b-cpu ]] ||
  die "Choose the event's disposable 70B CPU VM"
[[ "$account" =~ ^[a-z0-9]{3,24}$ ]] || die "Invalid storage account"

root=$(pwd -P)
service=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
iac=$(cd "$5" && pwd -P)
scratch=$(cd "$6" && pwd -P)
[[ "$service" == "$root/"* && "$iac" == "$root/"* && "$scratch" == "$root/tmp/"* ]] ||
  die "Run from the project root and use an existing scratch directory under its tmp/"
work=$(mktemp -d "$scratch/control.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Confirm the identity attached to the reviewed VM matches the identity used for
# storage and registry authentication. The client ID is a public identifier.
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
  ' > /dev/null || die "VM tags, region, size or managed identity differ from event IaC"

script="$work/command.sh"
echo 'set -eu' > "$script"
remote=/run/apertus70-vm/http
unit=foster-apertus70-http

put_source() {
  local base=$1 path relative=$2 target=$3 expected=${4:-} digest
  path=$(realpath "$base/$relative")
  [[ -f "$path" && "$path" == "$base/"* ]] || die "Unreviewed source path: $relative"
  digest=$(shasum -a 256 "$path" | awk '{print $1}')
  [[ -z "$expected" || "$digest" == "$expected" ]] || die "Reviewed IaC helper changed: $relative"
  {
    echo "base64 -d > '$target.new' <<'FOSTER_SOURCE'"
    gzip -n -c "$path" | base64
    echo
    echo FOSTER_SOURCE
    echo "gzip -dc '$target.new' > '$target.tmp'"
    echo "echo '$digest  $target.tmp' | sha256sum -c - >/dev/null"
    echo "chmod 0444 '$target.tmp' && mv -f '$target.tmp' '$target' && rm '$target.new'"
  } >> "$script"
}

case "$action" in
  start)
    az storage account show -g "$group" -n "$account" --query name --only-show-errors -o tsv |
      awk -v account="$account" '$0 == account { found=1 } END { exit !found }' || die "Storage account is outside the event group"
    cat >> "$script" <<EOF
umask 077
install -d -m 0700 /run/apertus70-vm '$remote'
exec 9>'$remote/control.lock'
flock -x 9
if systemctl is-active --quiet $unit.service; then
  echo FOSTER_HTTP_ACCEPTED
  exit 0
fi
if test -s '$remote/receipt.json'; then mv '$remote/receipt.json' '$remote/receipt.previous.json'; fi
EOF
    put_source "$iac" operator/guest.py "$remote/infra_guest.py" c6ace8bd25f022acd7b6892bf70bae443f60c070917f4edea63f107053738f0a
    put_source "$iac" operator/prepare-disk.sh /run/apertus70-vm/prepare-disk.sh 2fb477d0b24bf49d836092bc12a266956dfb644142333c01e56d490fa993a301
    put_source "$iac" worker/cpu_worker.py "$remote/cpu_worker.py" a9e3894de33960e0c88ceb220b14b88ee36ac52b9e11974a32da978f9f213d99
    for source in guest.py stage.py probe.py; do put_source "$service" "$source" "$remote/$source"; done
    cat >> "$script" <<EOF
systemctl reset-failed $unit.service >/dev/null 2>&1 || true
systemd-run --unit=$unit --property=RuntimeMaxSec=40min --property=TimeoutStopSec=30s \
  --property=WorkingDirectory='$remote' --property='ExecStopPost=-/usr/bin/docker rm -f foster70-http foster70-stage' \
  /usr/bin/python3 -u '$remote/guest.py' '$client' '$account'
echo FOSTER_HTTP_ACCEPTED
EOF
    ;;
  status)
    cat >> "$script" <<EOF
systemctl show $unit.service -p ActiveState -p SubState -p Result -p ExecMainStatus
journalctl --no-pager -o cat -u $unit.service -n 150 |
  grep -E '^(FOSTER_HTTP|HTTP70|verified [a-zA-Z0-9_.-]+ \([0-9]+ bytes\)$)' | tail -n 12 || true
test ! -s '$remote/receipt.json' || echo FOSTER_HTTP_RECEIPT_READY
echo FOSTER_HTTP_STATUS
EOF
    ;;
  receipt)
    cat >> "$script" <<'EOF'
python3 - <<'PY'
import json
from pathlib import Path

payload = json.dumps(json.loads(Path('/run/apertus70-vm/http/receipt.json').read_bytes()),
                     ensure_ascii=True, separators=(',', ':'), allow_nan=False)
if len(payload) > 3500:
    raise ValueError('Receipt exceeds Azure Run Command response budget')
print('FOSTER_HTTP_JSON=' + payload)
PY
EOF
    ;;
  stop)
    cat >> "$script" <<EOF
if systemctl is-active --quiet $unit.service; then systemctl stop $unit.service; fi
if systemctl is-active --quiet $unit.service; then exit 1; fi
if command -v docker >/dev/null && test -n "\$(docker ps -q -f name=^/foster70-http\$ -f name=^/foster70-stage\$)"; then exit 1; fi
echo FOSTER_HTTP_STOPPED
EOF
    ;;
esac

az vm run-command invoke -g "$group" -n "$vm" --command-id RunShellScript --scripts "@$script" \
  --only-show-errors --query 'value[0].message' -o tsv > "$work/result"
case "$action" in
  start) grep -Fx FOSTER_HTTP_ACCEPTED "$work/result" || die "Guest did not acknowledge dispatch" ;;
  status)
    grep -Fxq FOSTER_HTTP_STATUS "$work/result" || die "Guest status unavailable"
    sed -n '/^ActiveState=/p; /^SubState=/p; /^Result=/p; /^ExecMainStatus=/p; /^FOSTER_HTTP/p; /^HTTP70/p; /^verified /p' "$work/result"
    ;;
  receipt)
    sed -n 's/^FOSTER_HTTP_JSON=//p' "$work/result" | jq -es 'if length == 1 then .[0] else error("Guest receipt unavailable") end'
    ;;
  stop) grep -Fx FOSTER_HTTP_STOPPED "$work/result" || die "Guest did not confirm stop" ;;
esac
