"""Dispatch, recover or remove one frozen private eight-invoice Azure CPU run."""

import argparse
import base64
import gzip
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from uuid import UUID


HERE = Path(__file__).resolve().parent
REPO = HERE.parent
GROUP = "rg-20261204-hack-CH-BS-BSL-HackApertus"
ACCOUNT = "stapertus8e27a79552"
VM = "vm-apertus-70b-cpu"
IDENTITY = "id-apertus-worker"
IMAGE = ("acrapertus8e27a79552.azurecr.io/foster/apertus-70b-service@sha256:"
         "d07ab85c743e650c7658db48ff3861a498e1f72ebab998b6edb72e5c9979676f")
REMOTE = "/run/apertus70-vm/decision"
STORAGE = ["--account-name", ACCOUNT, "--container-name", "exchange", "--auth-mode", "login"]
LIMIT = 96 * 1024
FROZEN_INPUT = "385dc44ef17e54d370bd65e4a6cb71215ac99be58b0131794fcf47bda07c029a"
MANIFEST = "99c7c09754640712d14d20e453588a87d41c56c8a83428bd0d1ace5b6de5d40b"


class OperatorError(Exception):
    """Messages can be displayed without including input data, results, or credentials."""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parsed(raw):
    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise OperatorError("Duplicate JSON field.")
        return value

    return json.loads(raw, object_pairs_hook=unique)


def canonical_uuid(value):
    identifier = UUID(value)
    if str(identifier) != value or identifier.version != 4:
        raise OperatorError("Supply a canonical UUID4.")
    return value


def checked_input(path):
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not 0 < len(raw) <= LIMIT or sha(raw) != FROZEN_INPUT:
        raise OperatorError("Input differs from the reviewed blinded projection of the eight invoices.")
    return raw


def immutable(path, raw):
    if path.is_symlink():
        raise OperatorError("Unsafe local output path.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                if path.is_symlink() or path.read_bytes() != raw:
                    raise OperatorError("Local immutable run artifacts differ.")
        finally:
            temporary.unlink(missing_ok=True)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def source_files(root):
    infra = root / "project/project-iac/selfhost/size70/cpu-vm"
    paths = {
        "infra_guest.py": (infra / "operator/guest.py", "c6ace8bd25f022acd7b6892bf70bae443f60c070917f4edea63f107053738f0a"),
        "prepare-disk.sh": (infra / "operator/prepare-disk.sh", "2fb477d0b24bf49d836092bc12a266956dfb644142333c01e56d490fa993a301"),
        "cpu_worker.py": (infra / "worker/cpu_worker.py", "a9e3894de33960e0c88ceb220b14b88ee36ac52b9e11974a32da978f9f213d99"),
        "guest.py": (HERE / "guest.py", "56fec9e25979e74c8d2c80e6a7cbae0dc9392e51b7b98c42115052255d85e42c"),
        "stage.py": (HERE / "stage.py", "052bb2c928939208be10ad510dff302c9e200a808cccd36de2172f6d5591e32f"),
        "decision_guest.py": (HERE / "decision_guest.py", None),
        "decision_batch.py": (REPO / "decision_batch.py", None),
        "decision_protocol.json": (REPO / "decision_protocol.json", None),
        "decision_inputs.py": (REPO / "decision_inputs.py", None),
    }
    sources = {}
    for name, (path, expected) in paths.items():
        if path.resolve(strict=True) != path or not path.is_relative_to(root):
            raise OperatorError("Source escaped its reviewed location.")
        sources[name] = path.read_bytes()
        if expected and sha(sources[name]) != expected:
            raise OperatorError("An infrastructure or staging dependency changed.")
    return sources


def bindings(run_id, input_bytes, sources):
    return {"run_id": canonical_uuid(run_id), "input_sha256": sha(input_bytes),
            "runner_sha256": sha(sources["decision_batch.py"]), "protocol_sha256": sha(sources["decision_protocol.json"]),
            "inputs_source_sha256": sha(sources["decision_inputs.py"]), "image": IMAGE}


def azure(*args):
    response = subprocess.run(["az", *args, "--only-show-errors", "-o", "json"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=190)
    if response.returncode:
        raise OperatorError("Azure command failed (" + " ".join(args[:2]) + ").")
    return json.loads(response.stdout) if response.stdout.strip() else None


def private_storage():
    account = azure("storage", "account", "show", "-g", GROUP, "-n", ACCOUNT)
    if (account.get("name") != ACCOUNT or account.get("allowBlobPublicAccess") is not False
            or account.get("allowSharedKeyAccess") is not False or account.get("location") != "swedencentral"):
        raise OperatorError("Expected the event's private OAuth storage account.")
    container = azure("storage", "container", "show", "--account-name", ACCOUNT, "--auth-mode", "login", "-n", "exchange")
    if container.get("name") != "exchange" or container["properties"]["publicAccess"] is not None:
        raise OperatorError("The event exchange must be private.")


def vm_identity():
    identity = azure("identity", "show", "-g", GROUP, "-n", IDENTITY)
    vm = azure("vm", "show", "-g", GROUP, "-n", VM)
    identity_id = identity["id"].lower()
    if (not identity_id.endswith(f"/resourcegroups/{GROUP.lower()}/providers/microsoft.managedidentity/userassignedidentities/{IDENTITY}")
            or vm.get("name") != VM or vm.get("location") != "swedencentral"
            or vm["hardwareProfile"]["vmSize"] != "Standard_E48ds_v6"
            or vm["tags"].get("project") != "HackApertus-Basel" or vm["tags"].get("purpose") != "disposable-70b-cpu"
            or set(key.lower() for key in vm["identity"]["userAssignedIdentities"]) != {identity_id}):
        raise OperatorError("VM, size, or managed identity differs from the selected deployment.")
    client = identity["clientId"]
    if str(UUID(client)) != client:
        raise OperatorError("Invalid Azure managed identity client ID.")
    instance = vm["vmId"]
    if str(UUID(instance)) != instance:
        raise OperatorError("The disposable Azure VM has no valid instance ID.")
    return client, instance


def blob(action, name, *args):
    return azure("storage", "blob", action, *STORAGE, "--name", name, *args)


def fetch(name, folder):
    if blob("exists", name, "--query", "exists") is not True:
        return None
    props = blob("show", name, "--query", "properties.{size:contentLength,etag:etag}")
    if type(props["size"]) is not int or not 0 < props["size"] <= LIMIT or not props["etag"]:
        raise OperatorError("Invalid private exchange object size or ETag.")
    dest = folder / name.rsplit("/", 1)[1]
    blob("download", name, "--if-match", props["etag"], "--file", str(dest), "--start-range", "0",
         "--end-range", str(props["size"] - 1), "--overwrite", "true", "--no-progress", "--query", "null")
    raw = dest.read_bytes()
    if len(raw) != props["size"]:
        raise OperatorError("Incomplete private blob readback.")
    return raw, props["etag"]


def sealed_contents(receipt, binding):
    value = parsed(receipt)
    expected = dict(binding, profile="cpu-bf16", threads=24, network="none", manifest_sha256=MANIFEST)
    if not isinstance(value, dict) or any(value.get(key) != field for key, field in expected.items()):
        raise OperatorError("Result differs from the frozen request or software identity.")
    raw = base64.b64decode(value["sealed_base64"], validate=True)
    if not raw or sha(raw) != value["sealed_sha256"]:
        raise OperatorError("Invalid sealed result or result digest.")
    seal = parsed(raw)
    if (not isinstance(seal, dict) or any(seal.get(key) != binding[key] for key in
            ("runner_sha256", "protocol_sha256", "input_sha256", "image"))
            or seal.get("checkpoint_manifest_sha256") != MANIFEST or seal.get("native_calls") != 8
            or not isinstance(seal.get("rows"), list) or len(seal["rows"]) != 8):
        raise OperatorError("Nested seal differs from the requested eight native decisions.")
    return raw, value


def save_result(result, binding, dest):
    raw, value = sealed_contents(result[0], binding)
    immutable(dest / "sealed.json", raw)
    metadata = {key: value[key] for key in binding}
    for key in ("sealed_sha256", "setup_s", "staging_s", "batch_s", "threads", "network", "profile",
                "manifest_sha256", "checkpoint_source"):
        metadata[key] = value[key]
    metadata.update(result_etag=result[1], transport_envelope_sha256=sha(result[0]))
    immutable(dest / "transport.json", encoded(metadata))


def launch_script(sources, client, binding):
    marker = sha(encoded({"binding": binding, "sources": {key: sha(raw) for key, raw in sources.items()}}))
    lines = ["set -eu", "umask 077", f"install -d -m 0700 /run/apertus70-vm {REMOTE}",
             f"exec 9>{REMOTE}/dispatch.lock", "flock -x 9",
             f"if test -f {REMOTE}/dispatch; then test \"$(cat {REMOTE}/dispatch)\" = '{marker}'; "
             "echo FOSTER_DECISION_PREVIOUSLY_DISPATCHED; exit 0; fi"]
    for name, raw in sources.items():
        target = f"{REMOTE}/{name}"
        compressed = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
        lines.extend([f"printf '%s' '{compressed}' | base64 -d | gzip -dc > {target}.new",
                      f"echo '{sha(raw)}  {target}.new' | sha256sum -c - >/dev/null",
                      f"chmod 0444 {target}.new", f"mv {target}.new {target}"])
    lines.extend([f"install -m 0444 {REMOTE}/prepare-disk.sh /run/apertus70-vm/prepare-disk.sh",
                  f"printf '%s\\n' '{marker}' > {REMOTE}/dispatch",
                  "systemd-run --unit=foster-apertus70-decision --property=RuntimeMaxSec=40min "
                  "--property=TimeoutStopSec=30s --property='ExecStopPost=-/usr/bin/docker rm -f foster70-decision foster70-stage' "
                  f"--property=WorkingDirectory={REMOTE} /usr/bin/python3 -u {REMOTE}/decision_guest.py "
                  f"'{client}' '{binding['run_id']}' '{binding['input_sha256']}' || "
                  f"{{ rm -f {REMOTE}/dispatch; exit 1; }}", "echo FOSTER_DECISION_ACCEPTED"])
    return "\n".join(lines) + "\n"


def operate(action, scratch, run_id, input_path):
    root = Path.cwd().resolve(strict=True)
    expected = root / "tmp/foster-70b-comparison-20261205"
    if (scratch.resolve(strict=True) != expected
            or HERE != root / "project/foster-ai/models/foster-ai-apertus-70B-model/operator"):
        raise OperatorError("Run in the event project with its specific 70B task directory.")
    input_path = input_path.resolve(strict=True)
    if input_path != expected / "inputs/input.json":
        raise OperatorError("Supply the frozen inputs/input.json from the task directory.")
    run_id = canonical_uuid(run_id)
    raw = checked_input(input_path)
    sources = source_files(root)
    binding = bindings(run_id, raw, sources)
    private_storage()
    dest = expected / run_id
    if dest.is_symlink():
        raise OperatorError("Unsafe run directory.")
    if action == "start":
        dest.mkdir(mode=0o700, exist_ok=True)
        immutable(dest / "binding.json", encoded(binding))
        if (dest / "closed.json").exists() or (dest / "transport.json").exists():
            return "previously completed or closed"
    elif (dest / "binding.json").read_bytes() != encoded(binding):
        raise OperatorError("Run binding no longer matches local source or input.")
    prefix = f"selfhost/size70/decisions/{run_id}"
    input_name, result_name = prefix + "/input.json", prefix + "/result.json"
    with tempfile.TemporaryDirectory(dir=dest) as temporary:
        work = Path(temporary)
        input_blob = fetch(input_name, work)
        if input_blob and input_blob[0] != raw:
            raise OperatorError("The immutable input blob differs from the proposed bytes.")
        result = fetch(result_name, work)
        if action == "start" and not result:
            client, instance = vm_identity()
            immutable(dest / "vm.json", encoded({"vm_id": instance, "run_id": run_id}))
            if input_blob is None:
                staged = work / "frozen-input.json"
                staged.write_bytes(raw)
                blob("upload", input_name, "--file", str(staged), "--if-none-match", "*", "--overwrite", "false",
                     "--content-type", "application/json", "--no-progress", "--query", "null")
                verified = fetch(input_name, work)
                if not verified or verified[0] != raw:
                    raise OperatorError("Immutable input failed its upload readback.")
            command = work / "dispatch.sh"
            command.write_text(launch_script(sources, client, binding))
            reply = azure("vm", "run-command", "invoke", "-g", GROUP, "-n", VM, "--command-id", "RunShellScript",
                          "--scripts", "@" + str(command), "--query", "value[].message")
            markers = {line for message in reply for line in message.splitlines()}
            if not markers.intersection({"FOSTER_DECISION_ACCEPTED", "FOSTER_DECISION_PREVIOUSLY_DISPATCHED"}):
                raise OperatorError("The VM did not acknowledge the private batch.")
            return "submitted"
        if result:
            save_result(result, binding, dest)
        elif action == "collect":
            raise OperatorError("The sealed result is pending.")
        if action == "cleanup":
            # A failed attempt can be cleaned once its VM is absent. Protect an active worker from losing its input.
            if input_blob and not result and azure("vm", "list", "-g", GROUP, "--query", f"[?name=='{VM}'].name"):
                raise OperatorError("The result is absent and the disposable VM still exists.")
            for name, obj in ((input_name, input_blob), (result_name, result)):
                if obj:
                    blob("delete", name, "--if-match", obj[1], "--query", "null")
                if blob("exists", name, "--query", "exists") is not False:
                    raise OperatorError("Private exchange cleanup failed verification.")
            immutable(dest / "closed.json", encoded(binding))
            return "cleaned"
        return "collected"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "collect", "cleanup"])
    parser.add_argument("--scratch", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--input", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(operate(args.action, args.scratch, args.run_id, args.input))
    except OperatorError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
    except Exception as error:
        print("Controller failed (" + type(error).__name__ + ").", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
