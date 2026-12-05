"""Replay the 69 frozen replacement cases against hash-pinned local verification scripts."""

import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import platform
import runpy
import sys

QA = Path(__file__).resolve().parent
INFRA = QA.parents[1]
OPERATOR_DIGESTS = {
    "route_check.py": "527bf97b2d545785c039d8d07e80cc1d908be831a963116981378f1b9484e4a7",
    "service_tag_preflight.py": "cb0ec5fc398cccccebe0bc24d6c8bf6e4ddf756f68203e52b7af8612b11a9728",
}


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def block_external_action(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system", "os.posix_spawn", "os.exec"}:
        raise RuntimeError(f"External operation disabled during offline QA: {event}")


def run_fixture(filename):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        runpy.run_path(str(QA / filename), run_name="__main__")
    return json.loads(output.getvalue())


def main():
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    if QA != INFRA / "work" / "route-qa":
        raise RuntimeError("Unexpected QA folder")
    for name, required in OPERATOR_DIGESTS.items():
        if file_hash(INFRA / name) != required:
            raise RuntimeError(f"Operator source digest differs: {name}")
    sys.dont_write_bytecode = True
    sys.addaudithook(block_external_action)
    sys.path.insert(0, str(INFRA))
    route = run_fixture("resource_cases.py")
    cache = run_fixture("cache_cases.py")
    if route["case_counts"] != {"invalid_tags": 5, "passed": 2, "rejected": 44}:
        raise AssertionError("Resource fixture counts differ")
    if cache["tag_cache_qa"] != {"accepted": 1, "rejections": 13, "retry_accepted": 4}:
        raise AssertionError("Cache fixture counts differ")
    names = ("run_offline.py", "resource_cases.py", "cache_cases.py")
    print(json.dumps({
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "cases_passed": 69,
        "method": "Mocked Azure CLI projections and DNS. Local cache fixtures. Network and child processes disabled.",
        "boundary": "Exercises validation logic after CLI projection. Live ARM, DNS, storage transfers, and paid resources were outside these fixtures.",
        "operator_sha256": OPERATOR_DIGESTS,
        "fixture_sha256": {name: file_hash(QA / name) for name in names},
        "resource_case_results": route,
        "cache_case_results": cache,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
