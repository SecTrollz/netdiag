"""Round 7: bounded investigation orchestration and evidence-based conclusions."""
import argparse
import datetime
import ipaddress
import json
import socket
from pathlib import Path
from urllib.parse import urlsplit
import execution
import dns_evidence as dns
import transport_routing as transport
import tls_http as tls
import proxy_android as proxy
import verified_path
import path_ownership

def read_json(path):
    return json.loads(Path(path).read_text())

def resolve(ev, host, label):
    record, output = ev.run(label, [__import__("sys").executable, "-c",
        "import socket,json,sys; print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo(sys.argv[1],None,0,socket.SOCK_STREAM)})))",
        host], timeout=12)
    try:
        ips = sorted({str(ipaddress.ip_address(x)) for x in json.loads(output)})
    except (ValueError, TypeError):
        ips = []
    return {"record":record["id"],"addresses":ips,"status":record["status"]}

def controls(ev, registry):
    host = registry["domain"]
    expected = {str(ipaddress.ip_address(x)) for x in registry["A"]+registry["AAAA"]}
    observed = resolve(ev,host,"control-resolution")
    actual = set(observed["addresses"])
    age = (datetime.datetime.now(datetime.timezone.utc).date() -
           datetime.date.fromisoformat(registry["reference_date"])).days
    result = {"expected":sorted(expected),"observed":observed,
              "unexpected":sorted(actual-expected),"missing":sorted(expected-actual),
              "reference_age_days":age,"reference_current":0<=age<=registry["review_after_days"],
              "pinned":{},"providers":{}}
    for ip in sorted(expected):
        addr = "["+ip+"]" if ":" in ip else ip
        rec, raw = ev.run("control-pinned",["curl","-q","--noproxy","*","--proto","=https",
            "--silent","--show-error","--connect-timeout","5","--max-time","12",
            "--resolve",host+":443:"+addr,"--output","/dev/null","--write-out","%{json}",
            "https://"+host+"/"], timeout=15)
        try:
            data=json.loads(raw)
        except ValueError:
            data={}
        result["pinned"][ip]={"record":rec["id"],"verified_response":
            rec.get("exit")==0 and data.get("ssl_verify_result")==0 and
            bool(data.get("http_code")),"http":data.get("http_code")}
    for provider in registry["control_providers"]:
        result["providers"][provider["name"]]=[
            transport.attempt(str(ipaddress.ip_address(ip)),443,4) for ip in provider["ipv4"]]
    return result

def correlate(state):
    findings=[]
    def add(code, observation, possibilities, next_test):
        findings.append({"code":code,"observation":observation,
            "possible_explanations":possibilities,"next_test":next_test,
            "responsible_party":"NOT_ESTABLISHED"})
    c=state.get("controls",{})
    if c.get("unexpected"):
        add("CONTROL_DNS_DIFFERENCE",c["unexpected"],
            ["legitimate address rotation","resolver discrepancy","DNS interference"],
            "Compare independently validated authoritative records and reference freshness.")
    if c and not c.get("reference_current"):
        add("REFERENCE_REVIEW_REQUIRED","Reference outside review window",
            ["stale reference","incorrect device clock"],"Revalidate externally before attributing discrepancy.")
    local=state.get("resolution",{})
    if local and not local.get("addresses"):
        add("LOCAL_RESOLUTION_UNAVAILABLE",local,["no address records","resolver failure","local restrictions"],
            "Inspect authoritative and encrypted DNS evidence; supply independently verified destination addresses.")
    t=state.get("transport",{})
    for row in t.get("transport",[]):
        if not row["counts"].get("CONNECTED"):
            add("TCP_CONNECTION_NOT_ESTABLISHED",{"ip":row["ip"],"port":row["port"],"counts":row["counts"]},
                ["destination service unavailable","local or upstream filtering","routing failure"],
                "Inspect failed-route traces and compare contemporaneous external measurements.")
    for row in state.get("tls",{}).get("results",[]):
        for mode, trust in row.get("trust",{}).items():
            if trust["status"]!="VERIFIED":
                add("TLS_NOT_VERIFIED",{"ip":row["ip"],"trust_mode":mode,"record":trust["record"]},
                    ["certificate mismatch","trust configuration","handshake or tool failure"],
                    "Inspect complete presented chain and validation transcript.")
    for name, stage in state["stages"].items():
        if stage["status"]!="COMPLETE":
            add("STAGE_"+stage["status"],{"stage":name,"detail":stage.get("detail")},
                ["missing capability","unavailable input","execution failure"],"Inspect stage evidence.")
    return {"findings":findings,"attribution":"NOT_ESTABLISHED",
            "note":"No finding is not proof of network integrity. Collection success is not diagnostic success."}

def investigate(args):
    ev=dns.Evidence(args.output)
    state={"target":args.url,"stages":{},"started":dns.utc()}
    path=ev.root/"investigation.json"
    def save():
        state["assessment"]=correlate(state)
        execution.checkpoint(path,state)
    def stage(name, fn):
        print("NetDiag:",name,flush=True)
        state["stages"][name]={"status":"RUNNING"}
        save()
        try:
            state[name]=fn()
            state["stages"][name]={"status":"COMPLETE"}
        except Exception as exc:
            state["stages"][name]={"status":"FAILED","detail":str(exc)}
        save()
    def skip(name,reason):
        state["stages"][name]={"status":"SKIPPED","detail":reason}
        save()
    host=dns.dns_name(urlsplit(args.url).hostname).rstrip(".")
    port=urlsplit(args.url).port or 443
    status="FAILED"
    try:
        stage("environment",lambda:{"capabilities":execution.capabilities(),
                                    "dependencies":execution.dependency_inventory()})
        stage("controls",lambda:controls(ev,read_json(Path(__file__).with_name("control-reference.json"))))
        stage("resolution",lambda:resolve(ev,host,"target-resolution"))
        stage("dns",lambda:(dns.investigate(ev,host+".",args.trust_anchor),
                            read_json(ev.root/"dns-summary.json"))[1])
        ips=sorted(set(args.ip or state.get("resolution",{}).get("addresses",[])))
        if not args.ip:
            # Do not automatically connect to private addresses returned by unexpected DNS.
            ips=[x for x in ips if ipaddress.ip_address(x).is_global]
        state["selected_addresses"]=ips[:16]
        state["omitted_addresses"]=ips[16:]
        save()
        ips=ips[:16]
        if ips:
            stage("transport",lambda:transport.investigate(ev,ips,sorted({port,80}),3,5,
                      args.routing_lookup,args.external_measurements))
            def tls_stage():
                bundle=None
                if args.ca_bundle:
                    bundle=ev.root/"reference-ca.pem"
                    bundle.write_bytes(args.ca_bundle.read_bytes())
                return tls.investigate(ev,host,port,args.url,ips,bundle)
            stage("tls",tls_stage)
        else:
            skip("transport","No usable destination addresses")
            skip("tls","No usable destination addresses")
        stage("android",lambda:proxy.android(ev,args.adb_serial,args.extended_readonly))
        if args.pac:
            stage("pac",lambda:proxy.collect_pac(ev,args.pac,args.pac_sha256))
        if args.pac_result:
            def proxy_stage():
                rows=proxy.routes(args.pac_result)
                if len(rows)>16:
                    raise ValueError("Too many PAC directives")
                seen=set()
                for i,row in enumerate(rows):
                    key=(row["directive"],row.get("endpoint"))
                    if key in seen:
                        row["duplicate"]=True
                    elif row["status"]=="SUPPORTED" and (row["directive"]=="DIRECT" or args.test_proxies):
                        row["observations"]=proxy.test_route(ev,row,args.url,i)
                    seen.add(key)
                return rows
            stage("proxy",proxy_stage)
        stage("verified_path",lambda:verified_path.recover(ev,args.url,ips,
            args.ca_bundle,args.spki_pin,args.body_sha256,[],3))
        if args.operator:
            stage("path_ownership",lambda:path_ownership.collect(ev,args.operator,
                state.get("verified_path",{})))
        status="COLLECTED" if all(x["status"]=="COMPLETE" for x in state["stages"].values()) else "PARTIAL"
    except KeyboardInterrupt:
        status="INTERRUPTED"
    finally:
        state["status"]=status
        state["finished"]=dns.utc()
        save()
        ev.seal(status)
    print(path,flush=True)
    return 0 if status=="COLLECTED" else 1

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url",required=True)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--ip",action="append",default=[])
    p.add_argument("--trust-anchor",type=Path)
    p.add_argument("--ca-bundle",type=Path)
    p.add_argument("--operator",help="Name or chosen label for path inventory")
    p.add_argument("--spki-pin")
    p.add_argument("--body-sha256")
    p.add_argument("--routing-lookup",action="store_true")
    p.add_argument("--external-measurements",type=Path)
    p.add_argument("--pac")
    p.add_argument("--pac-sha256")
    p.add_argument("--pac-result")
    p.add_argument("--test-proxies",action="store_true")
    p.add_argument("--adb-serial")
    p.add_argument("--extended-readonly",action="store_true")
    args=p.parse_args()
    try:
        proxy.https_url(args.url)
        dns.dns_name(urlsplit(args.url).hostname)
        if not 1 <= (urlsplit(args.url).port or 443) <= 65535:
            raise ValueError("Invalid port")
        args.ip=sorted({str(ipaddress.ip_address(x)) for x in args.ip})
        if len(args.ip)>16:
            raise ValueError("At most 16 explicit addresses")
        if args.adb_serial and not __import__("re").fullmatch(r"[A-Za-z0-9_.:\[\]-]+",args.adb_serial):
            raise ValueError("Invalid ADB serial")
        if args.spki_pin and not __import__("re").fullmatch(r"sha256//[A-Za-z0-9+/]{43}=",args.spki_pin):
            raise ValueError("Invalid SPKI pin")
        if args.body_sha256 and not __import__("re").fullmatch(r"[a-f0-9]{64}",args.body_sha256):
            raise ValueError("Invalid body SHA-256")
        if args.pac_sha256 and not __import__("re").fullmatch(r"[A-Fa-f0-9]{64}",args.pac_sha256):
            raise ValueError("Invalid PAC fingerprint")
    except ValueError as exc:
        p.error(str(exc))
    return investigate(args)

if __name__=="__main__":
    raise SystemExit(main())
