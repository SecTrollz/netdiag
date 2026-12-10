"""Round 7: bounded investigation orchestration and evidence-based conclusions."""
import argparse
import datetime
import ipaddress
import json
import os
import socket
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
import execution
import dns_evidence as dns
import transport_routing as transport
import tls_http as tls
import proxy_android as proxy
import verified_path
import path_ownership
import diagnostic_foundation
import protocol_diagnostics
import integrated_evidence
import autonomous
import management_reference
import graph_management
import mobile_management
import incident_reporting
import incident_transport

def read_json(path):
    return json.loads(Path(path).read_text())

def resolve(ev, host, label):
    record, output = ev.run(label, [sys.executable, "-c",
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
            "--resolve",host+":443:"+addr,"--output",os.devnull,"--write-out","%{json}",
            "https://"+host+"/"], timeout=15)
        try:
            data=json.loads(raw)
        except ValueError:
            data={}
        if not isinstance(data,dict):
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
        if row.get("sni_comparison",{}).get("different"):
            add("SNI_BEHAVIOR_DIFFERENCE",{"ip":row["ip"],"details":row.get("handshake_details",{})},
                ["legitimate virtual hosting","server TLS policy","network interference"],
                "Compare authenticated measurements on an independently controlled network.")
        for mode, trust in row.get("trust",{}).items():
            if trust["status"]!="VERIFIED":
                add("TLS_NOT_VERIFIED",{"ip":row["ip"],"trust_mode":mode,"record":trust["record"]},
                    ["certificate mismatch","trust configuration","handshake or tool failure"],
                    "Inspect complete presented chain and validation transcript.")
    comparison=state.get("verified_path",{}).get("comparison",{})
    if comparison and not comparison.get("baseline_eligible") and comparison.get("qualifying_alternatives"):
        add("BASELINE_FAILED_ALTERNATIVE_VERIFIED",comparison,
            ["different DNS or connection configuration","transient network variation"],
            "Review per-attempt failure codes and destination authentication records.")
    for name, stage in state["stages"].items():
        if stage["status"] not in ("COMPLETE","RUNNING"):
            add("STAGE_"+stage["status"],{"stage":name,"detail":stage.get("detail")},
                ["missing capability","unavailable input","execution failure"],"Inspect stage evidence.")
    return {"findings":findings,"attribution":"NOT_ESTABLISHED",
            "note":"No finding is not proof of network integrity. Collection success is not diagnostic success."}

def write_report(ev,state):
    paths=state.get("verified_path",{})
    ownership=state.get("path_ownership",{})
    report={"target":state["target"],"operator":ownership.get("operator","Local operator"),
        "recommendation":paths.get("recommended_route"),"confidence":paths.get("confidence","UNAVAILABLE"),
        "configuration_argv":paths.get("configuration_argv"),
        "expected_body_sha256_on_reuse":paths.get("expected_body_sha256_on_reuse"),
        "management_identities":ownership.get("identities",[]),
        "management_observations":ownership.get("observations",[]),
        "management_probes":ownership.get("probes",[]),
        "path_inventory":ownership.get("paths",[]),
        "findings":correlate(state)["findings"],
        "reverse_dns":state.get("reverse_dns",{}),
        "address_evidence":state.get("address_evidence",{}),
        "forward_dnssec":state.get("dns",{}).get("local_validation",{}),
        "tls_evidence":state.get("tls",{}),
        "transport":state.get("transport",{}).get("transport",[]),
        "physical_separation":"NOT_ESTABLISHED",
        "comparison":paths.get("comparison",{}),
        "diagnostic_foundation":diagnostic_foundation.summarize(paths,state.get("transport",{}),state.get("address_evidence",{})),
        "reference_provenance":paths.get("reference_provenance"),
        "protocol_diagnostics":state.get("protocol_diagnostics",{}),
        "kernel_routes":state.get("kernel_routes",{}),
        "content_comparison":integrated_evidence.compare_content(paths),
        "signed_reference":state.get("signed_reference",{}),
        "identity_comparison":integrated_evidence.identity_comparison(ownership,state.get("signed_reference",{})),
        "platform_validation":state.get("platform_validation",{}),
        "autonomous_management":state.get("autonomous_management",{}),
        "graph_management":state.get("graph_management",{}),
        "mobile_management":state.get("mobile_management",{}),
        "management_reference":management_reference.compare(state.get("autonomous_management",{}),
                                                               state.get("signed_reference",{})),
        "explanation":paths.get("explanation","No path result available")}
    execution.checkpoint(ev.root/"final-report.json",report)
    (ev.root/"summary.txt").write_text(integrated_evidence.render_report(report),encoding="utf-8")
    print("\nNetDiag result:",report["explanation"],flush=True)
    print("Management identity:",ownership.get("identity_status","UNAVAILABLE"),flush=True)
    for row in report["path_inventory"]:
        print(row["label"],"-",row["verified_attempts"],"/",row["total_attempts"],
              "verified; infrastructure owner:",row["ownership"],flush=True)
    print("Evidence:",ev.root/"final-report.json",flush=True)
    return {"file":"final-report.json"}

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
        origins={}
        for ip in args.ip:
            origins.setdefault(ip,[]).append({"source":"operator","trust":"OPERATOR_SUPPLIED"})
        if not args.ip:
            for ip in state.get("resolution",{}).get("addresses",[]):
                if ipaddress.ip_address(ip).is_global:
                    origins.setdefault(ip,[]).append({"source":"system","trust":"UNVERIFIED"})
            for item in state.get("dns",{}).get("destination_candidates",[]):
                ip=item["ip"]
                if ipaddress.ip_address(ip).is_global:
                    origins.setdefault(ip,[]).append(item)
        state["address_evidence"]=origins
        ips=sorted(origins,key=lambda ip:(
            not any(x["trust"]=="DNSSEC_VALIDATED" for x in origins[ip]),
            not any(x["trust"]=="ENCRYPTED_RESOLVER_RESPONSE" for x in origins[ip]),ip))
        if not args.ip:
            # Do not automatically connect to private addresses returned by unexpected DNS.
            ips=[x for x in ips if ipaddress.ip_address(x).is_global]
        state["selected_addresses"]=ips[:16]
        state["omitted_addresses"]=ips[16:]
        save()
        ips=ips[:16]
        stage("platform_validation",lambda:integrated_evidence.platform_report(ev))
        stage("kernel_routes",lambda:integrated_evidence.route_observations(ev,ips))
        if getattr(args,"signed_reference",None):
            stage("signed_reference",lambda:integrated_evidence.signed_reference(ev,*args.signed_reference))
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
        def verify_stage():
            bundle=ev.root/"reference-ca.pem" if args.ca_bundle else None
            if bundle and not bundle.is_file():
                bundle.write_bytes(args.ca_bundle.read_bytes())
            return verified_path.recover(ev,args.url,ips,bundle,args.spki_pin,args.body_sha256,args.authorized_proxy,3)
        stage("verified_path",verify_stage)
        stage("protocol_diagnostics",lambda:protocol_diagnostics.investigate(ev,
            state.get("tls",{}),state.get("verified_path",{}),
            ev.root/"reference-ca.pem" if args.ca_bundle else None,args.spki_pin,args.body_sha256))
        stage("path_ownership",lambda:path_ownership.collect(ev,args.operator or "Local operator",
            state.get("verified_path",{})))
        stage("autonomous_management",lambda:autonomous.investigate(ev))
        if getattr(args, "management_online", False):
            stage("graph_management", lambda:graph_management.collect(ev, state.get("autonomous_management", {})))
            stage("mobile_management", lambda:mobile_management.collect(ev, state.get("autonomous_management", {})))
        stage("reverse_dns",lambda:dns.reverse_evidence(ev,ips,args.trust_anchor))
        stage("final_report",lambda:write_report(ev,state))
        status="COLLECTED" if all(x["status"]=="COMPLETE" for x in state["stages"].values()) else "PARTIAL"
    except KeyboardInterrupt:
        status="INTERRUPTED"
    finally:
        state["status"]=status
        state["finished"]=dns.utc()
        save()
        ev.seal(status)
    print(path,flush=True)
    if status=="INTERRUPTED":
        return 130
    if not state.get("verified_path",{}).get("recommended_route"):
        return 2
    return 0 if status=="COLLECTED" else 1

def investigate_device(args):
    ev = dns.Evidence(args.output)
    status = "FAILED"
    try:
        management = autonomous.investigate(ev)
        reference = integrated_evidence.signed_reference(ev, *args.signed_reference) if args.signed_reference else {}
        graph = graph_management.collect(ev, management) if args.management_online else {}
        mobile = mobile_management.collect(ev, management) if args.management_online else {}
        report = {
            "target": None,
            "operator": args.operator or "Local operator",
            "explanation": "Read-only device management investigation",
            "autonomous_management": management,
            "graph_management": graph,
            "mobile_management": mobile,
            "management_reference": management_reference.compare(management, reference),
        }
        execution.checkpoint(ev.root / "final-report.json", report)
        summary = integrated_evidence.render_report(report)
        (ev.root / "summary.txt").write_text(summary, encoding="utf-8")
        print(summary, end="")
        print(ev.root / "final-report.json")
        determined = management["local_management"] in ("REPORTED_ACTIVE", "REPORTED_ABSENT")
        active_relationship = any(row["lifecycle"] == "REPORTED_ACTIVE"
                                  for row in management["relationships"])
        authorized = graph.get("status") != "AUTHORIZATION_UNAVAILABLE" and all(
            provider["inventory_query"] == "OK" for provider in mobile.get("providers", [])
        )
        complete = authorized and management["local_management"] != "CONFLICTING" and (
            determined or active_relationship
        )
        status = "COLLECTED" if complete else "PARTIAL"
        return 0 if status == "COLLECTED" else 1
    except KeyboardInterrupt:
        status = "INTERRUPTED"
        return 130
    finally:
        ev.seal(status)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--url", help="Run the full investigation against an authorized HTTPS destination")
    mode.add_argument("--report-incident-from", type=Path, metavar="EVIDENCE",
                      help="Run incident intake using an existing sealed investigation")
    mode.add_argument("--retry-incident-delivery", type=Path, metavar="DELIVERY",
                      help="Retry one previously approved redacted notice")
    mode.add_argument("--incident-inbox", action="store_true", help="Display notices from the incident ledger")
    mode.add_argument("--device-only", action="store_true", help="Investigate local device management only")
    p.add_argument("--output", type=Path, help="New directory for evidence")
    p.add_argument("--ip",action="append",default=[])
    p.add_argument("--trust-anchor",type=Path)
    p.add_argument("--ca-bundle",type=Path)
    p.add_argument("--signed-reference",nargs=3,type=Path,metavar=("JSON","SIGNATURE","PUBLIC_KEY"))
    online = p.add_mutually_exclusive_group()
    online.add_argument("--management-online", action="store_true", default=True,
                        help="Query authorized management services (default)")
    online.add_argument("--management-offline", action="store_false", dest="management_online",
                        help="Skip live management service collection")
    p.add_argument("--operator",help="Name or chosen label for path inventory")
    p.add_argument("--spki-pin")
    p.add_argument("--body-sha256")
    p.add_argument("--authorized-proxy",action="append",default=[],help="Explicitly authorized HTTPS proxy endpoint")
    p.add_argument("--routing-lookup",action="store_true")
    p.add_argument("--external-measurements",type=Path)
    p.add_argument("--pac")
    p.add_argument("--pac-sha256")
    p.add_argument("--pac-result")
    p.add_argument("--test-proxies",action="store_true")
    p.add_argument("--adb-serial")
    p.add_argument("--extended-readonly",action="store_true")
    p.add_argument("--report-incident", action="store_true", help="Offer incident intake after this run")
    p.add_argument("--incident-cloud", action="store_true",
                   help="Read the Cloudflare maintainer inbox instead of the local ledger")
    p.add_argument("--incident-watch", action="store_true",
                   help="Stream new notices when used with --incident-inbox")
    p.add_argument("--incident-ledger", type=Path, help="Private maintainer ledger path")
    p.add_argument("--incident-archive-dir", action="append", type=Path, default=[],
                   help="Optional archive mirror directory; repeat for multiple archives")
    args=p.parse_args()
    ledger = args.incident_ledger if args.incident_ledger is not None else incident_reporting.default_ledger()
    if args.report_incident and (args.report_incident_from or args.incident_inbox or args.retry_incident_delivery):
        p.error("--report-incident applies when running a new investigation")
    if (args.incident_watch or args.incident_cloud) and not args.incident_inbox:
        p.error("--incident-watch and --incident-cloud require --incident-inbox")
    if args.retry_incident_delivery:
        try:
            status = incident_transport.deliver(args.retry_incident_delivery)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            p.exit(2, "Incident delivery error: " + str(exc) + "\n")
        print("Maintainer delivery:", status)
        return 0 if status == "DELIVERED" else 2
    if args.incident_inbox:
        try:
            if args.incident_cloud:
                notices = incident_transport.cloud_inbox(args.incident_watch)
                if not args.incident_watch:
                    print(json.dumps(notices, indent=2))
            elif args.incident_watch:
                incident_reporting.watch_notices(ledger)
            else:
                print(json.dumps(incident_reporting.list_notices(ledger), indent=2))
        except KeyboardInterrupt:
            return 130
        except (OSError, ValueError, sqlite3.Error) as exc:
            p.exit(2, "Incident ledger error: " + str(exc) + "\n")
        return 0
    if args.report_incident_from:
        return run_incident(args.report_incident_from, ledger, args.incident_archive_dir)
    if args.output is None:
        args.output = Path("netdiag-evidence-" + uuid4().hex[:12])
    if not args.url:
        result = investigate_device(args)
        return finish_run(args, ledger, result)
    try:
        proxy.https_url(args.url)
        dns.dns_name(urlsplit(args.url).hostname)
        if not 1 <= (urlsplit(args.url).port or 443) <= 65535:
            raise ValueError("Invalid port")
        verified_path.validate_proxy_urls(args.authorized_proxy)
        for reference in (args.ca_bundle,args.trust_anchor):
            if reference and not reference.is_file():
                raise ValueError("Reference file unavailable: "+str(reference))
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
    result = investigate(args)
    return finish_run(args, ledger, result)


def finish_run(args, ledger, status):
    if args.report_incident and status != 130:
        return run_incident(args.output, ledger, args.incident_archive_dir) or status
    return status


def run_incident(evidence, ledger, archive_dirs):
    try:
        incident_reporting.run(evidence, ledger, archive_dirs)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        print("Incident intake error:", exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0

if __name__=="__main__":
    raise SystemExit(main())
