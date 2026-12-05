"""Stage the pinned private release on the Azure VM's temporary disk."""

import json
import sys
from pathlib import Path

from azure.identity import ManagedIdentityCredential
from azure.storage.blob import ContainerClient

from cpu_worker import CHECKPOINT_SHA, download_snapshot, verified_json


def main(client_id, account):
    manifest = Path("/opt/foster70/checkpoint.json").read_bytes()
    checkpoint = verified_json(manifest, CHECKPOINT_SHA)
    with ManagedIdentityCredential(client_id=client_id) as identity, ContainerClient(
        f"https://{account}.blob.core.windows.net", "exchange", credential=identity,
        max_chunk_get_size=16 * 1024**2,
    ) as container:
        files, size = download_snapshot(container, checkpoint, Path("/checkpoint"))
    print(json.dumps({"checkpoint_files": files, "checkpoint_bytes": size}), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
