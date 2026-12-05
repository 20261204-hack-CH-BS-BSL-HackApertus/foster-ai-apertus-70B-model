"""Verify the isolated 70B VM's active same-region Blob route before fetching weights."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from uuid import UUID

from service_tag_preflight import read_cache, utc_time


HERE = Path(__file__).resolve().parent
SUB = "8703c97b-a5bf-484d-b8d0-f739f22aec8e"
GROUP = "rg-20261204-hack-CH-BS-BSL-HackApertus"
REGION = "swedencentral"
BASE = f"/subscriptions/{SUB}/resourceGroups/{GROUP}/providers/"
SUFFIX = "apertus-70b-cpu"
VM, NIC = "vm-" + SUFFIX, "nic-" + SUFFIX
VNET, NSG, DISK = "vnet-" + SUFFIX, "nsg-" + SUFFIX, "os-" + SUFFIX
ACCOUNT = "stapertus8e27a79552"
HOST = ACCOUNT + ".blob.core.windows.net"
VM_ID = BASE + "Microsoft.Compute/virtualMachines/" + VM
NIC_ID = BASE + "Microsoft.Network/networkInterfaces/" + NIC
DISK_ID = BASE + "Microsoft.Compute/disks/" + DISK
SUBNET_ID = BASE + "Microsoft.Network/virtualNetworks/" + VNET + "/subnets/private"
NSG_ID = BASE + "Microsoft.Network/networkSecurityGroups/" + NSG
STORAGE_ID = BASE + "Microsoft.Storage/storageAccounts/" + ACCOUNT
SCHEDULE_ID = BASE + "Microsoft.DevTestLab/schedules/shutdown-computevm-" + VM
SKU = "Standard_E48ds_v6"
RUN = "foster-70b-comparison-20261205-replacement"
WORKER_ID = BASE + "Microsoft.ManagedIdentity/userAssignedIdentities/id-apertus-worker"
REGIONAL_TAG = "Storage.SwedenCentral"
ENDPOINT_HOP = "virtualnetworkserviceendpoint"


class CheckError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CheckError(message)


def arm_id(value, expected):
    return isinstance(value, str) and value.casefold() == expected.casefold()


def command(args, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "verification deadline elapsed")
    try:
        result = subprocess.run(args, check=True, capture_output=True, text=True, timeout=min(50, remaining))
    except subprocess.SubprocessError:
        raise CheckError("read-only command did not succeed: " + " ".join(args[:4])) from None
    return result.stdout


def az(args, deadline, projection=None):
    command_args = ["az", *args, "--subscription", SUB, "--only-show-errors", "-o", "json"]
    if projection:
        command_args += ["--query", projection]
    return json.loads(command(command_args, deadline))


def raw_resource(resource_id, api_version):
    return ["resource", "show", "--ids", resource_id, "--api-version", api_version]


def inspect_resources(shutdown, deadline, cache, started_at):
    requests = {
        "subscription": (["account", "show"], "{id:id,state:state,cloud:environmentName}"),
        "vm": (["vm", "show", "-g", GROUP, "-n", VM],
               "{id:id,region:location,state:provisioningState,size:hardwareProfile.vmSize,nics:networkProfile.networkInterfaces[].id,"
               "disk:storageProfile.osDisk.managedDisk.id,tags:tags,vmId:vmId,created:timeCreated,"
               "identity:identity.type,worker_ids:keys(identity.userAssignedIdentities)}"),
        "nic": (["network", "nic", "show", "-g", GROUP, "-n", NIC],
                "{id:id,region:location,state:provisioningState,vm:virtualMachine.id,ips:ipConfigurations[]."
                "{subnet:subnet.id,public:not_null(publicIPAddress.id,publicIpAddress.id),private:privateIPAddress,kind:privateIPAllocationMethod}}"),
        "subnet": (["network", "vnet", "subnet", "show", "-g", GROUP, "--vnet-name", VNET, "-n", "private"],
                   "{id:id,state:provisioningState,nsg:networkSecurityGroup.id,routeTable:routeTable.id,endpoints:serviceEndpoints}"),
        "nsg": (["network", "nsg", "show", "-g", GROUP, "-n", NSG],
                "{id:id,region:location,state:provisioningState,rules:securityRules}"),
        "disk": (["disk", "show", "-g", GROUP, "-n", DISK],
                 "{id:id,region:location,state:provisioningState,owner:managedBy,size:to_number(not_null(diskSizeGB,diskSizeGb)),tier:sku.name}"),
        "store": (["storage", "account", "show", "-g", GROUP, "-n", ACCOUNT],
                  "{id:id,endpoint:primaryEndpoints.blob,primary:primaryLocation,state:provisioningState,availability:statusOfPrimary}"),
        "schedule": (raw_resource(SCHEDULE_ID, "2018-09-15"),
                     "{id:id,region:location,config:properties}"),
        "routes": (["network", "nic", "show-effective-route-table", "-g", GROUP, "-n", NIC], None),
    }
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = {key: pool.submit(az, args, deadline, query) for key, (args, query) in requests.items()}
        data = {key: future.result() for key, future in futures.items()}
    subscription, vm, nic = data["subscription"], data["vm"], data["nic"]
    require(subscription == {"id": SUB, "state": "Enabled", "cloud": "AzureCloud"}, "unexpected subscription")
    for key, rid in (("vm", VM_ID), ("nic", NIC_ID), ("disk", DISK_ID), ("nsg", NSG_ID)):
        res = data[key]
        require(arm_id(res["id"], rid) and res["region"] == REGION and res["state"] == "Succeeded",
                f"{key} identity, region, or provisioning state mismatch")
    require(vm["size"] == SKU and vm["tags"].get("foster_run") == RUN,
            "VM size or run tag mismatch")
    require(str(UUID(vm["vmId"])) == vm["vmId"].lower() and UUID(vm["vmId"]).int != 0
            and utc_time(started_at) <= utc_time(vm["created"]), "VM identity predates or differs from the replacement run")
    require(vm["identity"] == "UserAssigned" and len(vm["worker_ids"]) == 1
            and arm_id(vm["worker_ids"][0], WORKER_ID), "unexpected VM worker identity")
    require(len(vm["nics"]) == 1 and arm_id(vm["nics"][0], NIC_ID) and arm_id(vm["disk"], DISK_ID), "VM bindings mismatch")
    require(arm_id(nic["vm"], VM_ID) and len(nic["ips"]) == 1, "NIC bindings mismatch")
    ip_config = nic["ips"][0]
    require(ip_config["public"] is None and arm_id(ip_config["subnet"], SUBNET_ID)
            and ip_config["kind"] == "Dynamic" and ipaddress.ip_address(ip_config["private"]) in ipaddress.ip_network("10.242.70.0/27"),
            "unexpected NIC private or public address configuration")
    disk = data["disk"]
    require(arm_id(disk["owner"], VM_ID) and disk["tier"] == "StandardSSD_LRS" and disk["size"] == 64, "OS disk mismatch")
    subnet = data["subnet"]
    require(arm_id(subnet["id"], SUBNET_ID) and subnet["state"] == "Succeeded"
            and arm_id(subnet["nsg"], NSG_ID) and subnet["routeTable"] is None, "unexpected subnet associations")
    endpoints = [ep for ep in subnet["endpoints"] if ep["service"] == "Microsoft.Storage"
                 and ep["provisioningState"] == "Succeeded" and REGION in ep.get("locations", [])]
    require(len(endpoints) == 1, "storage service endpoint absent or not provisioned")
    inbound = [r for r in data["nsg"]["rules"] if r["direction"] == "Inbound" and r["priority"] <= 100]
    any_fields = ("protocol", "sourcePortRange", "destinationPortRange", "sourceAddressPrefix", "destinationAddressPrefix")
    require(len(inbound) == 1 and inbound[0]["priority"] == 100 and inbound[0]["access"] == "Deny"
            and all(inbound[0][field] == "*" for field in any_fields), "priority 100 inbound deny mismatch")
    store = data["store"]
    require(arm_id(store["id"], STORAGE_ID) and store["primary"] == REGION and store["state"] == "Succeeded"
            and store["availability"].lower() == "available" and store["endpoint"] == "https://" + HOST + "/",
            "storage primary identity or region mismatch")
    schedule = data["schedule"]
    config = schedule["config"]
    require(arm_id(schedule["id"], SCHEDULE_ID) and schedule["region"] == REGION and arm_id(config["targetResourceId"], VM_ID)
            and config["status"] == "Enabled" and config["provisioningState"] == "Succeeded" and config["timeZoneId"] == "UTC"
            and config["dailyRecurrence"]["time"] == shutdown and config["taskType"] == "ComputeVmShutdownTask",
            "shutdown schedule differs from pinned target/time")
    dns = command(["dig", "+time=3", "+tries=1", "+short", "A", HOST], deadline)
    addresses = sorted({ipaddress.IPv4Address(line) for line in dns.splitlines() if re.fullmatch(r"[0-9.]+", line)})
    require(addresses, "storage hostname did not return an A record")
    matches = active_routes(data["routes"], [cache["tag"]], addresses)
    return {"run_id": RUN, "vm": VM_ID, "vm_id": vm["vmId"], "vm_created_at_utc": vm["created"],
            "started_at_utc": started_at, "worker_identity": vm["worker_ids"][0],
            "vm_size": SKU, "os_disk_gib": disk["size"], "region": REGION, "storage_hostname": HOST,
            "storage_primary_region": store["primary"], "subnet": SUBNET_ID, "service_endpoint": endpoints[0]["service"],
            "endpoint_state": endpoints[0]["provisioningState"], "private_nic": NIC_ID, "direct_public_ip": None,
            "inbound_rule_priority": 100, "inbound_rule": "Deny *", "network_route_table_attached": False,
            "address_resolution": "operator DNS A records, independently matched to the regional Storage service tag",
            "matching_routes": matches, "shutdown_utc": shutdown, "shutdown_target": config["targetResourceId"]}


def active_routes(routes, tags, addresses):
    tags_by_name = {t["name"].casefold(): t["properties"] for t in tags}
    regional = tags_by_name[REGIONAL_TAG.casefold()]
    require(regional["region"] == REGION and regional["systemService"] == "AzureStorage", "regional service tag mismatch")
    regional_ranges = [ipaddress.ip_network(prefix) for prefix in regional["addressPrefixes"] if ":" not in prefix]
    require(addresses and all(isinstance(ip, ipaddress.IPv4Address) for ip in addresses), "expected IPv4 A records")
    require(all(any(ip in network for network in regional_ranges) for ip in addresses), "storage DNS outside the official regional service tag")
    records = routes["value"] if isinstance(routes, dict) else routes
    candidates = {ip: [] for ip in addresses}
    for route in records:
        if route["state"] != "Active":
            continue
        entries = route["addressPrefix"]
        if isinstance(entries, str):
            entries = [entries]
        for entry in entries:
            # The global Storage tag contains the independently verified regional subset.
            # Only regional DNS addresses pass the check above.
            tag = regional if entry.casefold() == "storage" else tags_by_name.get(entry.casefold())
            prefixes = tag["addressPrefixes"] if tag else [entry]
            for prefix in prefixes:
                try:
                    network = ipaddress.ip_network(prefix, strict=False)
                except ValueError:
                    continue
                for ip in addresses:
                    if network.version == 4 and ip in network:
                        candidates[ip].append((network.prefixlen, route["nextHopType"], str(network), entry))
    answers = []
    for ip, entries in candidates.items():
        require(entries, f"no active route for {ip}")
        longest = max(item[0] for item in entries)
        most_specific = [item for item in entries if item[0] == longest]
        require(all(item[1].casefold() == ENDPOINT_HOP for item in most_specific),
                f"most specific active route for {ip} does not use a storage service endpoint")
        numeric = [item for item in most_specific if "/" in item[3] and ":" not in item[3]]
        require(numeric, f"no numeric winning service endpoint route for {ip}")
        _, hop, prefix, original = numeric[0]
        answers.append({"ip": str(ip), "prefix": prefix, "route_entry": original, "next_hop": hop})
    return answers


def main():
    require(HERE.parent.parent.name == "foster-70b-comparison-20261205" and HERE.parent.name == "replacement"
            and HERE.name == "infra", "unexpected replacement operator directory")
    variables = json.loads((HERE / "terraform.tfvars.json").read_text())
    shutdown = variables["shutdown_utc"]
    require(variables["vm_size"] == SKU and re.fullmatch(r"(?:[01]\d|2[0-3])[0-5]\d", shutdown), "unexpected Terraform vars")
    start_bytes = (HERE / "started.json").read_bytes()
    started = json.loads(start_bytes)
    require(started["run_id"] == RUN and started["subscription_id"] == SUB, "incorrect run in lifecycle receipt")
    pin = started.get("service_tag_cache_sha256")
    require(isinstance(pin, str), "run is missing its pre-allocation service-tag digest")
    cache = read_cache(pin, start_utc=started["started_at_utc"])
    deadline = time.monotonic() + 118
    while time.monotonic() < deadline:
        try:
            proof = inspect_resources(shutdown, deadline, cache, started["started_at_utc"])
            read_cache(pin, start_utc=started["started_at_utc"])
            break
        except (CheckError, KeyError, TypeError, ValueError, OSError) as exc:
            print(f"Route check pending ({type(exc).__name__}): {str(exc)[:160]}", file=sys.stderr, flush=True)
            time.sleep(max(0, min(5, deadline - time.monotonic())))
    else:
        raise CheckError("verification could not establish the cost-bound private checkpoint path before the deadline")
    proof["service_tag_cache_sha256"] = pin
    proof["started_sha256"] = hashlib.sha256(start_bytes).hexdigest()
    proof["service_tag_checked_at_utc"] = cache["checked_at_utc"]
    proof["service_tag_arm_response_sha256"] = cache["arm_response_sha256"]
    proof["verified_at_utc"] = datetime.now(timezone.utc).isoformat()
    proof["operator_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    with tempfile.NamedTemporaryFile(dir=HERE, mode="w", prefix=".route-verified-", delete=False) as temp:
        json.dump(proof, temp, indent=2)
        temp.write("\n")
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, HERE / "route-verified.json")
    print(json.dumps({"verified_at_utc": proof["verified_at_utc"], "matching_routes": proof["matching_routes"]}))


if __name__ == "__main__":
    try:
        main()
    except (CheckError, KeyError, TypeError, ValueError, OSError) as error:
        raise SystemExit(str(error))
