"""Run the pinned private HTTP server on the disposable Azure BF16 VM."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic

import infra_guest


HERE = Path(__file__).resolve().parent
IMAGE = ("acrapertus8e27a79552.azurecr.io/foster/apertus-70b-service@sha256:"
         "d07ab85c743e650c7658db48ff3861a498e1f72ebab998b6edb72e5c9979676f")
MANIFEST_SHA = "99c7c09754640712d14d20e453588a87d41c56c8a83428bd0d1ace5b6de5d40b"
STAGER = "foster70-stage"
SERVER = "foster70-http"
PORT = "8710"
COMMON = ["--pull=never", "--read-only", "--user", "65534:65534", "--cap-drop=ALL",
          "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,size=2g,mode=1777",
          "--pids-limit=1024", "--log-opt", "max-size=5m", "--log-opt", "max-file=2"]


def now():
    return datetime.now(timezone.utc).isoformat()


def mount(source, dest, *, writable=False):
    return ["--mount", f"type=bind,src={source},dst={dest}" + ("" if writable else ",readonly")]


def stage(scratch, client_id, account):
    snapshot = scratch / ("foster70-" + MANIFEST_SHA)
    if snapshot.exists():
        if snapshot.is_symlink() or not snapshot.is_dir() or snapshot.stat().st_uid != 0:
            raise RuntimeError("Unexpected existing snapshot directory")
        return snapshot, "cached"
    # Only publish a completed snapshot. A failed download can be retried safely.
    with tempfile.TemporaryDirectory(prefix="foster70-incoming-", dir=scratch) as incoming:
        partial = Path(incoming) / "snapshot"
        partial.mkdir(mode=0o755)
        os.chown(partial, 65534, 65534)
        command = ["docker", "run", "--name", STAGER, "--rm", *COMMON, "--network=host",
                   "--env", "PYTHONPATH=/opt/selfhost", "--env", "PYTHONUNBUFFERED=1",
                   *mount(partial, "/checkpoint", writable=True),
                   *mount(HERE / "stage.py", "/opt/foster70-stage/stage.py"),
                   *mount(HERE / "cpu_worker.py", "/opt/foster70-stage/cpu_worker.py"),
                   "--entrypoint", "python3", IMAGE, "/opt/foster70-stage/stage.py", client_id, account]
        subprocess.run(command, check=True, timeout=18 * 60)
        for path in partial.iterdir():
            if path.is_symlink() or not path.is_file():
                raise RuntimeError("Unexpected object in staged snapshot")
            os.chown(path, 0, 0)
            path.chmod(0o444)
        os.chown(partial, 0, 0)
        partial.chmod(0o555)
        partial.rename(snapshot)
    return snapshot, "downloaded"


def memory_peaks():
    pid = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}", SERVER], text=True).strip()
    if not pid.isdecimal() or int(pid) < 2:
        raise RuntimeError("Service process unavailable")
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    high = next(line.split() for line in status if line.startswith("VmHWM:"))
    if high[2] != "kB":
        raise RuntimeError("Unexpected VmHWM units")
    peaks = {"process_peak_rss_bytes": int(high[1]) * 1024}
    groups = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    for entry in groups:
        if entry.startswith("0::/") and entry != "0::/":
            root = Path("/sys/fs/cgroup")
            group = (root / entry[4:]).resolve()
            group.relative_to(root)
            counter = group / "memory.peak"
            if counter.is_file():
                value = counter.read_text().strip()
                if value.isdecimal():
                    peaks["container_peak_memory_bytes"] = int(value)
    return peaks


def main(client_id, account):
    infra_guest.checked_uuid(client_id)
    if not re.fullmatch(r"[a-z0-9]{3,24}", account):
        raise ValueError("Invalid storage account")
    if HERE != Path("/run/apertus70-vm/http") or os.geteuid() != 0:
        raise RuntimeError("Use the disposable VM's verified guest controller")
    # Reuse the IaC's guarded NVMe preparation and short-lived ACR credential exchange.
    # The release registry is shared with the original CPU job.
    if IMAGE.split("/")[0] != infra_guest.REGISTRY:
        raise ValueError("Pinned image registry differs from the IaC registry")
    infra_guest.IMAGE = IMAGE
    started = now()
    begin = monotonic()
    print("HTTP70 preparing Azure NVMe and pinned service image", flush=True)
    infra_guest.prepare(client_id)
    if (infra_guest.STATE / "ready").read_text().strip() != IMAGE:
        raise RuntimeError("VM was prepared for a different image")
    scratch = Path((infra_guest.STATE / "scratch-path").read_text().strip()).resolve(strict=True)
    if not scratch.is_mount() or scratch == Path("/") or shutil.disk_usage(scratch).total < 175 * 1024**3:
        raise RuntimeError("Dedicated Azure scratch disk required")
    setup_s = round(monotonic() - begin, 3)
    print("HTTP70 staging and hashing the pinned private checkpoint", flush=True)
    begin = monotonic()
    snapshot, source = stage(scratch, client_id, account)
    staging_s = round(monotonic() - begin, 3)
    physical = subprocess.check_output(["lscpu", "--parse=CORE,SOCKET"], text=True)
    threads = len({row for row in physical.splitlines() if row and not row.startswith("#")})
    if not 1 <= threads <= len(os.sched_getaffinity(0)):
        raise RuntimeError("Invalid physical core count")
    print(f"HTTP70 starting network-isolated service with {threads} CPU threads", flush=True)
    command = ["docker", "run", "-d", "--name", SERVER, *COMMON, "--network=none",
               "--env", "HF_ENABLE_PARALLEL_LOADING=false", "--env", "TOKENIZERS_PARALLELISM=false",
               "--env", f"OMP_NUM_THREADS={threads}", "--env", f"MKL_NUM_THREADS={threads}",
               *mount(snapshot, "/checkpoint"), IMAGE, "serve", "--snapshot", "/checkpoint",
               "--profile", "cpu-bf16", "--threads", str(threads), "--port", PORT]
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    probe = subprocess.check_output(["docker", "exec", "-i", SERVER, "python3", "-", PORT],
                                   input=(HERE / "probe.py").read_bytes(), timeout=18 * 60)
    result = json.loads(probe)
    receipt = {"started_at": started, "measured_at": now(), "image": IMAGE,
               "manifest_sha256": MANIFEST_SHA, "checkpoint_files": len(list(snapshot.iterdir())),
               "checkpoint_bytes": sum(path.stat().st_size for path in snapshot.iterdir()),
               "snapshot_source": source, "setup_s": setup_s, "staging_s": staging_s,
               "profile": "cpu-bf16", "threads": threads, "network": "none", "port": int(PORT),
               **memory_peaks(), "http": result}
    temporary = HERE / "receipt.new"
    temporary.write_text(json.dumps(receipt, separators=(",", ":")) + "\n")
    temporary.replace(HERE / "receipt.json")
    print("FOSTER_HTTP_RECEIPT_READY", flush=True)
    # The authorized caller can continue using the private service until stop or expiry.
    subprocess.run(["docker", "wait", SERVER], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    finally:
        if shutil.which("docker"):
            subprocess.run(["docker", "rm", "-f", STAGER, SERVER],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
