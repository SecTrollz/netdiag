"""Authorized local DNS inventory and differential validation; no configuration changes."""
import argparse
import concurrent.futures as cf
import ipaddress
import json
import re
import secrets
import socket
import struct
import time
from pathlib import Path
from dns_evidence import Evidence, utc
from execution import checkpoint

LOCAL = tuple(map(ipaddress.ip_network, ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","100.64.0.0/10","fc00::/7","fe80::/10")))

def allowed(ip):
    return any(ip.version == n.version and ip in n for n in LOCAL)

def scope(networks, hosts, limit=4096):
    selected=set()
    for raw in networks:
        net=ipaddress.ip_network(raw,strict=True)
        if not any(net.version==n.version and net.subnet_of(n) for n in LOCAL):
            raise ValueError("Only explicitly authorized local ranges are supported")
        if net.num_addresses>limit:
            raise ValueError("Range too large; select smaller ranges or explicit known IPv6 addresses")
        selected.update(str(x) for x in net.hosts())
        if len(selected)>limit:
            raise ValueError("Combined scope exceeds host budget")
    for raw in hosts:
        ip=ipaddress.ip_address(raw)
        if not allowed(ip):
            raise ValueError("Address is outside supported local scope")
        selected.add(str(ip))
    if len(selected)>limit:
        raise ValueError("Combined scope exceeds host budget")
    return sorted(selected,key=lambda x:(ipaddress.ip_address(x).version,int(ipaddress.ip_address(x))))

def discover(ev):
    # Discovery records are candidates, not automatic authorization to scan.
    results={}
    for label, argv in (
        ("addresses",["ip","-j","address"]),
        ("routes4",["ip","-j","route","show","table","all"]),
        ("routes6",["ip","-j","-6","route","show","table","all"]),
        ("neighbors",["ip","-j","neigh"]),
        ("android-dns",["getprop"]),
        ("connectivity",["dumpsys","connectivity"]),
    ):
        rec,raw=ev.run("lan-"+label,argv,timeout=10)
        results[label]={"record":rec["id"],"status":rec["status"]}
    return results

def packet(name, ident):
    labels=name.rstrip(".").split(".")
    encoded=b"".join(bytes([len(x)])+x.encode("ascii") for x in labels)+b"\0"
    return struct.pack("!HHHHHH",ident,0x0100,1,0,0,0)+encoded+struct.pack("!HH",1,1)

def recv_exact(sock,n):
    out=b""
    while len(out)<n:
        chunk=sock.recv(n-len(out))
        if not chunk:
            raise OSError("short TCP DNS response")
        out+=chunk
    return out

def probe(ip,name,proto,timeout=1.5):
    ident=secrets.randbits(16)
    q=packet(name,ident)
    result={"ip":ip,"name":name,"transport":proto,"started":utc(),"query_hex":q.hex()}
    start=time.monotonic()
    try:
        family=socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family,socket.SOCK_DGRAM if proto=="udp" else socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip,53))
            if proto=="udp":
                s.send(q)
                data=s.recv(65535)
            else:
                s.sendall(struct.pack("!H",len(q))+q)
                data=recv_exact(s,struct.unpack("!H",recv_exact(s,2))[0])
            result["peer"]=list(s.getpeername())
            result["response_hex"]=data.hex()
            if len(data)<12:
                raise ValueError("short DNS header")
            rid,flags,qd,an,ns,ar=struct.unpack("!HHHHHH",data[:12])
            if rid!=ident or not flags&0x8000 or qd!=1 or data[12:12+len(q)-12].lower()!=q[12:].lower():
                raise ValueError("response does not match question")
            result.update(status="DNS_RESPONSE",rcode=flags&15,answers=an,
                          recursion_available=bool(flags&128),truncated=bool(flags&512),
                          authenticated_data_claim=bool(flags&32))
    except TimeoutError:
        result["status"]="TIMEOUT"
    except (OSError,ValueError) as exc:
        result.update(status="ERROR",error=str(exc))
    result["elapsed_ms"]=round((time.monotonic()-start)*1000,3)
    return result

def assess(ip, observations, approved):
    responses=[x for x in observations if x["status"]=="DNS_RESPONSE"]
    if not responses:
        return "NO_VALID_RESPONSE"
    if any(x["name"].endswith(".invalid.") and x.get("rcode")==0 and x.get("answers",0)>0 for x in responses):
        return "RESERVED_NEGATIVE_NAME_ANSWERED"
    if ip not in approved:
        return "UNLISTED_DNS_RESPONDER"
    return "LISTED_DNS_RESPONDER"

def investigate(ev, networks, hosts, approved):
    targets=scope(networks,hosts)
    state={"discovery":discover(ev),"authorized_ranges":networks,"explicit_hosts":hosts,
           "approved_resolvers":sorted(approved),"target_count":len(targets),"observations":[],
           "milestones":["scope authorized","network inventory collected"],
           "limitations":["No response does not establish absence.",
             "A responding address may be a transparent interception endpoint.",
             "Unlisted does not mean malicious; compare with DHCP, VPN and router configuration.",
             "IPv6 /64 exhaustive discovery is impractical; supply neighbor addresses.",
             "No automatic blocking, reconfiguration or attribution."]}
    out=ev.root/"local-dns-summary.json"
    checkpoint(out,state)
    negative=secrets.token_hex(8)+".invalid."
    def examine(ip):
        initial=[probe(ip,"example.com.",p) for p in ("udp","tcp")]
        if any(x["status"]=="DNS_RESPONSE" for x in initial):
            initial.extend(probe(ip,n,p) for n in (negative,"example.com.") for p in ("udp","tcp"))
        return {"ip":ip,"observations":initial,"finding":assess(ip,initial,approved)}
    with cf.ThreadPoolExecutor(max_workers=16) as pool:
        for i,row in enumerate(pool.map(examine,targets)):
            state["observations"].append(row)
            if i%32==0:
                checkpoint(out,state)
    state["milestones"].append("UDP and TCP responder discovery completed")
    # Preserve detailed dig responses from all identified responders for comparison.
    for i,row in enumerate(state["observations"]):
        if row["finding"]=="NO_VALID_RESPONSE":
            continue
        row["validation_records"]=[]
        for name in ("example.com.",negative,"dnssec-failed.org."):
            for mode in ("udp","tcp"):
                rec,_=ev.run("lan-validation-%d-%d"%(i,len(row["validation_records"])),
                    ["dig","-r","@"+row["ip"],name,"A","+dnssec","+time=2","+tries=1",
                     "+tcp" if mode=="tcp" else "+notcp"],timeout=6)
                row["validation_records"].append(rec["id"])
        checkpoint(out,state)
    state["milestones"].extend(["repeat and negative controls collected",
        "raw resolver comparison evidence preserved","authorization and attribution review required"])
    state["coverage"]="COMPLETE_FOR_EXPLICIT_SCOPE" if targets else "INVENTORY_ONLY"
    checkpoint(out,state)
    return state

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--subnet",action="append",default=[])
    p.add_argument("--host",action="append",default=[])
    p.add_argument("--approved-resolver",action="append",default=[])
    a=p.parse_args()
    try:
        scope(a.subnet,a.host)
        approved={str(ipaddress.ip_address(x)) for x in a.approved_resolver}
    except ValueError as e:
        p.error(str(e))
    ev=Evidence(a.output)
    status="FAILED"
    try:
        investigate(ev,a.subnet,a.host,approved)
        status="COLLECTED"
    except KeyboardInterrupt:
        status="INTERRUPTED"
    finally:
        ev.seal(status)
    return int(status!="COLLECTED")

if __name__=="__main__":
    raise SystemExit(main())
