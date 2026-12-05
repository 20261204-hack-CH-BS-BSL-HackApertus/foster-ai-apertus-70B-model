import copy, inspect, ipaddress, json, os, re, subprocess, sys, time
from collections import Counter
from pathlib import Path
from unittest.mock import patch
import route_check as rc
import service_tag_preflight as st
run = "foster-70b-comparison-20261205-replacement"
tag = {"name":"Storage.SwedenCentral","properties":{"region":"swedencentral","systemService":"AzureStorage","addressPrefixes":["57.150.58.0/23","13.51.159.192/26","2603:1030:e02:2::/64"]}}
def route(prefix, hop="VirtualNetworkServiceEndpoint", state="Active", source="Default"):
    return {"name":None,"state":state,"source":source,"nextHopType":hop,"nextHopIpAddress":[],"addressPrefix":prefix if isinstance(prefix,list) else [prefix],"disableBgpRoutePropagation":None}
top = {"id":rc.SUB,"state":"Enabled","cloud":"AzureCloud"}
base = {"region":rc.REGION,"state":"Succeeded","tags":{"foster_run":run,"project":"HackApertus-Basel","purpose":"disposable-70b-cpu"}}
vm_uuid = "58e20692-eeca-4dc5-bdf5-9ba71b8ccafe"
vm = {**base,"id":rc.VM_ID,"size":rc.SKU,"nics":[rc.NIC_ID],"disk":rc.DISK_ID,"vmId":vm_uuid,"vm_id":vm_uuid,"instance":vm_uuid,"instance_id":vm_uuid}
t0 = "2026-12-05T08:20:00+00:00"
vm.update({"created":"2026-12-05T08:20:01+00:00","worker_ids":[rc.WORKER_ID],"identity":"UserAssigned"})
ip = {"subnet":rc.SUBNET_ID,"public":None,"private":"10.242.70.4","kind":"Dynamic","version":"IPv4"}
nic = {**base,"id":rc.NIC_ID,"vm":rc.VM_ID,"ips":[ip]}
ep = {"service":"Microsoft.Storage","provisioningState":"Succeeded","locations":["swedencentral","swedensouth"]}
subnet = {"id":rc.SUBNET_ID,"state":"Succeeded","nsg":rc.NSG_ID,"routeTable":None,"endpoints":[ep]}
deny = {"name":"BlockUnsolicitedInbound","direction":"Inbound","priority":100,"access":"Deny","protocol":"*","sourcePortRange":"*","destinationPortRange":"*","sourceAddressPrefix":"*","destinationAddressPrefix":"*"}
nsg = {**base,"id":rc.NSG_ID,"rules":[deny]}
disk = {**base,"id":rc.DISK_ID,"owner":rc.VM_ID,"size":64,"tier":"StandardSSD_LRS"}
store = {"id":rc.STORAGE_ID,"endpoint":"https://"+rc.HOST+"/","primary":rc.REGION,"state":"Succeeded","availability":"available"}
schedule = {**base,"id":rc.SCHEDULE_ID,"config":{"targetResourceId":rc.VM_ID,"status":"Enabled","provisioningState":"Succeeded","timeZoneId":"UTC","dailyRecurrence":{"time":"0940"},"taskType":"ComputeVmShutdownTask"}}
routes = {"value":[route("0.0.0.0/0",hop="Internet"),route(["57.150.58.0/23","13.51.159.192/26"])]}
valid = dict(subscription=top,vm=vm,nic=nic,subnet=subnet,nsg=nsg,disk=disk,store=store,schedule=schedule,routes=routes)
dns = "blob.example.invalid.\n57.150.59.129\n13.51.159.193\n57.150.59.129\n"
queries = {("account","show"):"subscription",("vm","show"):"vm",("network","nic","show"):"nic",("network","vnet","subnet"):"subnet",("network","nsg","show"):"nsg",("disk","show"):"disk",("storage","account","show"):"store",("resource","show"):"schedule",("network","nic","show-effective-route-table"):"routes"}
counts=Counter()
def run_case(case, bad=None, dns_out=dns):
    calls=[]
    def fake_az(args, *rest):
        for prefix, key in queries.items():
            if tuple(args[:len(prefix)])==prefix:
                calls.append(key); return case[key]
        raise AssertionError(f"unexpected Azure command {args[0:3]}")
    def fake_command(args,*rest):
        assert args == ["dig","+time=3","+tries=1","+short","A",rc.HOST], args
        return dns_out
    with patch.object(rc,"az",side_effect=fake_az), patch.object(rc,"command",side_effect=fake_command), patch.object(subprocess,"run",side_effect=AssertionError("cannot invoke any process")):
        try:
            result=rc.inspect_resources("0940",time.monotonic()+15,{"tag":tag},t0)
        except (rc.CheckError, KeyError, TypeError, ValueError) as error:
            if bad is None: raise
            if bad is not True and not re.search(bad,str(error),re.I): raise AssertionError(f"unexpected cause {error} for {bad}")
            counts["rejected"]+=1
            return
        if bad is not None: raise AssertionError(f"accepted {bad}")
        assert {v["ip"] for v in result["matching_routes"]} == {"57.150.59.129","13.51.159.193"}
        assert all(v["next_hop"]=="VirtualNetworkServiceEndpoint" for v in result["matching_routes"])
        assert set(calls)==set(valid)
        counts["passed"]+=1
        return result
def edit(path, value):
    obj=copy.deepcopy(valid); part=obj
    for key in path[:-1]: part=part[key]
    part[path[-1]]=value
    return obj
def missing(path):
    obj=copy.deepcopy(valid); part=obj
    for key in path[:-1]: part=part[key]
    del part[path[-1]]
    return obj
res = run_case(copy.deepcopy(valid))
for path,v,why in [
    (("vm","tags","foster_run"),"foster-70b-comparison-20261205","run|tag"),
    (("vm","vmId"),"00000000-0000-0000-0000-000000000000","identity|run"),
    (("vm","vmId"),"not-a-uuid",True),
    (("vm","created"),"2026-12-05T08:19:59.999999+00:00","predates|run"),
    (("vm","identity"),"SystemAssigned","identity"),
    (("vm","worker_ids"),[rc.WORKER_ID+"-other"],"identity"),
    (("vm","worker_ids"),[rc.WORKER_ID,rc.WORKER_ID+"-other"],"identity"),
    (("vm","worker_ids"),[],"identity"),
    (("subnet","endpoints",0,"locations"),["swedensouth"],"endpoint"),
    (("routes","value",1,"addressPrefix"),["Storage.SwedenCentral"],"numeric"),
    (("routes","value",1,"addressPrefix"),["Storage"],"numeric"),
    (("vm","size"),"Standard_E64ds_v6","size|sku"),
    (("vm","id"),rc.VM_ID+"-other","identity"),
    (("vm","region"),"swedensouth","region"),
    (("vm","state"),"Updating","state"),
    (("vm","nics"),[rc.NIC_ID,rc.NIC_ID+"2"],"bind"),
    (("vm","disk"),rc.DISK_ID+"X","bind"),
    (("nic","ips",0,"public"),"not-null","NIC|address|public"),
    (("nic","ips",0,"private"),"10.12.1.2","NIC|address|private"),
    (("nic","ips",0,"private"),"::1","NIC|address|private|IPv4"),
    (("disk","size"),63,"disk"),
    (("disk","tier"),"Premium_LRS","disk"),
    (("disk","owner"),rc.VM_ID+"-other","disk"),
    (("subnet","routeTable"),"route-to-appliance","subnet|route"),
    (("subnet","endpoints"),[],"endpoint"),
    (("subnet","endpoints",0,"service"),"Microsoft.Storage.Global","endpoint"),
    (("subnet","endpoints",0,"provisioningState"),"Updating","endpoint"),
    (("nsg","rules",0,"access"),"Allow","inbound"),
    (("store","primary"),"swedensouth","storage"),
    (("store","endpoint"),"https://alternate.blob.core.windows.net/","storage"),
    (("schedule","config","status"),"Disabled","shutdown"),
    (("schedule","config","dailyRecurrence","time"),"1000","shutdown"),
    (("schedule","config","targetResourceId"),rc.VM_ID+"-other","shutdown"),
    (("routes","value",1,"addressPrefix"),["13.51.159.192/26"],"route|endpoint"),
    (("routes","value",1,"state"),"Invalid","route|endpoint"),
    (("routes","value",1,"nextHopType"),"VirtualAppliance","route|endpoint"),
]:
    run_case(edit(path,v), why)
run_case(missing(("vm","size")),True)
run_case(missing(("disk","size")),True)
run_case(copy.deepcopy(valid),True,"blob.example.invalid.\n")
run_case(copy.deepcopy(valid),True,dns+"1.1.1.1\n")
for particular in [route("57.150.59.129/32","Internet"),route("57.150.58.0/23","VirtualAppliance")]:
    case=copy.deepcopy(valid); case["routes"]["value"].append(particular); run_case(case,"route|endpoint")
case=copy.deepcopy(valid); case["routes"]["value"].append(route("57.150.59.129/32","Internet","Invalid")); run_case(case)
assert res["worker_identity"]==rc.WORKER_ID and res["vm_id"]==vm_uuid and res["run_id"]==run and res["started_at_utc"]==t0
case=copy.deepcopy(valid);case["routes"]["value"].append(route("Storage.SwedenCentral","Internet"));run_case(case,"route|endpoint")
try:rc.active_routes(routes,[tag],[ipaddress.IPv6Address("2603:1030:e02:2::1")])
except rc.CheckError:counts["rejected"]+=1
else:raise AssertionError("unexpected IPv6")
assert st.validate_tag(tag) == tag
for change,val in [("systemService","Unexpected"),("region","westus"),("addressPrefixes",["10.0.0.0/8"]),("addressPrefixes",["2603:1030:e02:2::/64"]),("addressPrefixes",[])]:
    invalid=copy.deepcopy(tag);invalid["properties"][change]=val
    try:st.validate_tag(invalid)
    except ValueError:counts["invalid_tags"]+=1
    else:raise AssertionError(f"accepted invalid tag {change}")
print(json.dumps({"case_counts":dict(counts),"valid_routes":res["matching_routes"],"run":run,"input":"mocked Azure CLI projections and DNS","cloud_calls":0},sort_keys=True))
