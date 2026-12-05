"""Fetch the authenticated regional Storage prefix list before VM allocation.

The preflight reuses its content-addressed evidence for up to six hours. Persist the
printed SHA-256 in started.json before allocating. The live verifier only reads
the pinned local record. This program performs no resource provisioning.
"""

import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent
WORK = ROOT / "work"
SUBSCRIPTION = "8703c97b-a5bf-484d-b8d0-f739f22aec8e"
REGION = "swedencentral"
REGIONAL_TAG = "Storage.SwedenCentral"
HOST = "management.azure.com"
PATH = (f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Network/locations/{REGION}"
        f"/serviceTagDetails?api-version=2024-05-01&tagName={REGIONAL_TAG}")
SOURCE = f"https://{HOST}{PATH}"
MAX_AGE_SECONDS = 6 * 3600
WINDOW_SECONDS = 5 * 60
POINTER = "service-tag-cache.sha256"
HEX = re.compile("[0-9a-f]{64}")


class CacheError(ValueError):
    pass


class StaleCache(CacheError):
    pass


def require(value, reason):
    if not value:
        raise CacheError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    require(isinstance(value, str) and HEX.fullmatch(value), "invalid cache digest")
    return value


def utc_time(value):
    parsed = datetime.fromisoformat(value)
    require(parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0, "expected a UTC timestamp")
    return parsed


def validate_tag(tag):
    props = tag["properties"]
    require(tag["name"] == REGIONAL_TAG and props["region"] == REGION and props["systemService"] == "AzureStorage",
            "unexpected regional service tag")
    prefixes = props["addressPrefixes"]
    require(isinstance(prefixes, list) and 0 < len(prefixes) <= 10000, "unexpected prefix list size")
    normalized = set()
    for prefix in prefixes:
        require(isinstance(prefix, str), "unexpected address prefix type")
        net = ipaddress.ip_network(prefix, strict=True)
        require(net.prefixlen > 0 and net.network_address.is_global and not net.network_address.is_multicast,
                "unexpected regional Storage address range")
        normalized.add(net)
    require(len(normalized) == len(prefixes) and any(net.version == 4 for net in normalized),
            "regional Storage prefixes lack unique IPv4 coverage")
    return tag


def checked_work():
    require(WORK.is_dir() and WORK.resolve() == WORK and ROOT.name == "infra" and
            ROOT.parent.name == "replacement" and ROOT.parent.parent.name == "foster-70b-comparison-20261205",
            "invalid replacement evidence directory")
    return WORK


def atomic_write(target, data):
    with tempfile.NamedTemporaryFile(dir=target.parent, mode="wb", prefix=".service-tag-", delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            Path(f.name).unlink(missing_ok=True)
            raise
    os.replace(f.name, target)


def read_cache(pin, *, now=None, start_utc=None):
    path = checked_work() / f"service-tag-{digest(pin)}.json"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as fp:
        state = os.fstat(fp.fileno())
        require(stat.S_ISREG(state.st_mode) and state.st_size <= 1024 * 1024, "invalid cache file")
        raw = fp.read()
    require(sha(raw) == pin, "service tag evidence differs from its pre-allocation SHA-256")
    obj = json.loads(raw)
    require(obj["schema"] == 1 and obj["source"] == SOURCE and obj["subscription_id"] == SUBSCRIPTION
            and obj["max_age_seconds"] == MAX_AGE_SECONDS, "cache origin or validity policy mismatch")
    digest(obj["arm_response_sha256"])
    fetched = utc_time(obj["checked_at_utc"])
    age = ((now or datetime.now(timezone.utc)) - fetched).total_seconds()
    if not 0 <= age <= MAX_AGE_SECONDS:
        raise StaleCache("service-tag preflight expired or has a future timestamp")
    if start_utc is not None:
        require(fetched <= utc_time(start_utc), "service-tag preflight postdates allocation")
    validate_tag(obj["tag"])
    return obj


def retry_seconds(status, headers, body, now):
    """Respect the longer of both Retry-After forms, the ARM body and the regional throttle window."""
    throttled = status == 429 or "RetryableErrorDueToTooManyCallsToThisOperation" in body
    if not throttled:
        return None
    seconds = [WINDOW_SECONDS]
    raw = headers.get("Retry-After")
    if raw and raw.isdecimal():
        seconds.append(int(raw))
    elif raw:
        try:
            seconds.append(max(0, (parsedate_to_datetime(raw) - now).total_seconds()))
        except (ValueError, OverflowError, TypeError):
            pass
    millis = headers.get("x-ms-retry-after-ms")
    if millis and millis.isdecimal():
        seconds.append(int(millis) / 1000)
    for count, unit in re.findall(r"retried in (\d+) (seconds?|minutes?)", body, re.IGNORECASE):
        seconds.append(int(count) * (60 if unit.lower().startswith("minute") else 1))
    return max(seconds) + 5


def fetch():
    while True:
        # The token remains in memory and goes only to the fixed authenticated ARM origin.
        token = subprocess.run(["az", "account", "get-access-token", "--subscription", SUBSCRIPTION,
                                "--resource", f"https://{HOST}/", "--query", "accessToken", "--output", "tsv",
                                "--only-show-errors"], check=True, capture_output=True, text=True, timeout=40).stdout.strip()
        require(token and "\n" not in token and "\r" not in token, "Azure CLI did not return a valid ARM token")
        conn = http.client.HTTPSConnection(HOST, timeout=60)
        try:
            conn.request("GET", PATH, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
            res = conn.getresponse()
            if res.status == 200:
                raw = res.read(1024 * 1024 + 1)
                require(len(raw) <= 1024 * 1024, "regional ARM response exceeds size limit")
                payload = json.loads(raw)
                items = payload.get("value", payload.get("values"))
                require(isinstance(items, list) and not payload.get("nextLink"), "incomplete ARM tag response")
                candidates = [x for x in items if x.get("name") == REGIONAL_TAG]
                require(len(candidates) == 1, "expected exactly one matching regional Storage tag")
                tag = validate_tag(candidates[0])
                return {"schema": 1, "source": SOURCE, "subscription_id": SUBSCRIPTION, "max_age_seconds": MAX_AGE_SECONDS,
                        "checked_at_utc": datetime.now(timezone.utc).isoformat(), "arm_response_sha256": sha(raw),
                        "tag": {"name": tag["name"], "properties": {k: tag["properties"][k]
                                for k in ("systemService", "region", "addressPrefixes")}}}
            body = res.read(16384).decode(errors="replace")
            delay = retry_seconds(res.status, res.headers, body, datetime.now(timezone.utc))
            if delay is None:
                raise CacheError(f"authenticated regional-tag query returned HTTP {res.status}")
        finally:
            conn.close()
        print(f"Azure limited service-tag lookups. Waiting {delay:.0f} seconds before retrying.", file=sys.stderr, flush=True)
        time.sleep(delay)


def preflight():
    work = checked_work()
    # Serialize acquisitions so concurrent callers reuse the first completed cache.
    lock = os.open(work / ".service-tag-preflight.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock, "r+") as fp:
        fcntl.flock(fp, fcntl.LOCK_EX)
        pointer = work / POINTER
        if pointer.exists():
            require(not pointer.is_symlink() and pointer.is_file() and pointer.stat().st_size == 65, "invalid cache pointer")
            pin = digest(pointer.read_text().strip())
            try:
                return pin, read_cache(pin)
            except StaleCache:
                pass
        obj = fetch()
        raw = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()
        pin = sha(raw)
        atomic_write(work / f"service-tag-{pin}.json", raw)
        checked = read_cache(pin)
        atomic_write(pointer, (pin + "\n").encode())
        return pin, checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", metavar="SHA256", help="validate an existing preflight without an Azure request")
    args = parser.parse_args()
    pin, obj = (args.verify, read_cache(args.verify)) if args.verify else preflight()
    print(json.dumps({"service_tag_cache_sha256": pin, "checked_at_utc": obj["checked_at_utc"],
                      "max_age_seconds": MAX_AGE_SECONDS, "source": SOURCE,
                      "prefix_count": len(obj["tag"]["properties"]["addressPrefixes"])}))


if __name__ == "__main__":
    try:
        main()
    except (CacheError, KeyError, TypeError, OSError, subprocess.SubprocessError) as err:
        raise SystemExit("service-tag preflight failed: " + str(err))
