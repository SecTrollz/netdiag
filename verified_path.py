"""Verified path recovery using explicitly authorized routes and independent endpoint references."""
import argparse
import ipaddress
import json
import statistics
import math
from pathlib import Path
from urllib.parse import urlsplit
from dns_evidence import Evidence, digest, dns_name
from execution import checkpoint

def validate_proxy_urls(proxy_urls):
    if len(proxy_urls)>4:
        raise ValueError("At most four authorized HTTPS proxies")
    for endpoint in proxy_urls:
        v=urlsplit(endpoint)
        if v.scheme!="https" or not v.hostname or not v.port or v.username or v.password or v.path or v.query or v.fragment:
            raise ValueError("Explicit authorized HTTPS proxy host and port required")
    return proxy_urls


def recover(ev, url, addresses, ca, pin, expected_body, proxy_urls, repeats):
    validate_proxy_urls(proxy_urls)
    u=urlsplit(url)
    host=dns_name(u.hostname).rstrip(".")
    port=u.port or 443
    routes=[{"name":"direct-system","options":[]}]
    for ip in addresses:
        address="["+ip+"]" if ":" in ip else ip
        routes.append({"name":"direct-pinned-"+ip,
                       "options":["--resolve",host+":"+str(port)+":"+address]})
    for i, endpoint in enumerate(proxy_urls):
        routes.append({"name":"authorized-proxy-"+str(i),
                       "options":["--noproxy","","--proxy",endpoint],"proxy":endpoint})
    result={"target":url,"reference_addresses":addresses,"ca_sha256":digest(ca) if ca else None,
            "spki_pin":pin,"expected_body_sha256":expected_body,"routes":[],
            "limitations":["TLS authenticates the endpoint, not every intervening router.",
                "No path is guaranteed to remain available or immune to denial of service.",
                "DNSSEC authenticates signed records; reverse PTR records do not authenticate an HTTPS service.",
                "An independent pin or body hash must originate from a trusted external source.",
                "Elapsed time ranks tested routes, not physical distance or hop count."]}
    summary=ev.root/"verified-paths.json"
    checkpoint(summary,result)
    for i, route in enumerate(routes):
        row={"name":route["name"],"options":route["options"],"attempts":[],
             "configured_proxy":route.get("proxy")}
        result["routes"].append(row)
        for n in range(repeats):
            body=ev.root/("path-%d-%d.body"%(i,n))
            args=["curl","-q","--noproxy","*","--proto","=https","--silent","--show-error",
                  "--connect-timeout","8","--max-time","25","--max-filesize","1048576",
                  "--output",str(body.resolve()),"--write-out","%{json}"]
            if ca:
                args+=["--cacert",str(ca.resolve())]
            if pin:
                args+=["--pinnedpubkey",pin]
            rec,raw=ev.run("path-%d-%d"%(i,n),args+route["options"]+[url],timeout=30)
            try:
                meta=json.loads(raw)
            except ValueError:
                meta={}
            if not isinstance(meta, dict):
                meta = {}
            observed=digest(body) if body.is_file() else None
            ok=(rec.get("exit")==0 and meta.get("ssl_verify_result")==0
                and isinstance(meta.get("http_code"), int) and 200<=meta["http_code"]<300
                and (not route.get("proxy") or meta.get("proxy_ssl_verify_result")==0)
                and observed is not None
                and (expected_body is None or expected_body==observed))
            row["attempts"].append({"record":rec["id"],"verified":ok,"http":meta.get("http_code"),
                "remote":meta.get("remote_ip"),"seconds":meta.get("time_total"),
                "local_ip":meta.get("local_ip"),"remote_port":meta.get("remote_port"),
                "http_version":meta.get("http_version"),"tls_verify_result":meta.get("ssl_verify_result"),
                "curl_exit":rec.get("exit"),"proxy_tls_verify_result":meta.get("proxy_ssl_verify_result"),
                "body_sha256":observed})
            checkpoint(summary,result)
        successes=[a for a in row["attempts"] if a["verified"]]
        row["eligible"]=len(successes)==repeats
        times=[a["seconds"] for a in successes if isinstance(a["seconds"],(float,int))
               and math.isfinite(a["seconds"]) and a["seconds"] >= 0]
        row["median_seconds"]=statistics.median(times) if len(times)==repeats else None
        checkpoint(summary,result)
    eligible=[r for r in result["routes"] if r["eligible"] and r["median_seconds"] is not None]
    winner=min(eligible,key=lambda r:r["median_seconds"]) if eligible else None
    result["recommended_route"]=winner["name"] if winner else None
    result["configuration_argv"]=None
    if winner:
        args=["curl","-q","--noproxy","*","--proto","=https","--fail",
              "--connect-timeout","8","--max-time","25","--max-filesize","1048576"]
        if ca:
            args += ["--cacert",str(ca.resolve())]
        if pin:
            args += ["--pinnedpubkey",pin]
        result["configuration_argv"]=args+winner["options"]+[url]
    result["expected_body_sha256_on_reuse"]=expected_body
    result["selection_basis"]="All repeated requests authenticated and complete; lowest measured median latency among qualifying routes."
    result["comparison"]={"baseline":result["routes"][0]["name"],
        "baseline_eligible":result["routes"][0]["eligible"],
        "qualifying_alternatives":[r["name"] for r in eligible if r["name"]!="direct-system"],
        "physical_separation":"NOT_ESTABLISHED"}
    result["baseline_scope"]="System DNS, no explicitly configured application proxy; OS routing and VPN policies still apply."
    result["reference_provenance"]="Operator supplied; independent provenance not established by this tool."
    result["physical_route_verified"]=False
    result["baseline_eligible"]=result["routes"][0]["eligible"]
    result["independent_reference_supplied"]=bool(pin or ca)
    result["content_reference_supplied"]=bool(expected_body)
    result["controlled_failure_reproduced"]=False
    result["confidence"]="INDEPENDENT_PIN_VERIFIED" if winner and pin else (
        "PKI_VERIFIED" if winner else "NO_VERIFIED_PATH")
    result["explanation"]=("Use "+winner["name"]+"; all repeated HTTPS requests passed the configured authentication and content checks, with median latency "+str(winner["median_seconds"])+" seconds."
        if winner else "No tested path met the verification criteria.")
    checkpoint(summary,result)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url",required=True)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--ip",action="append",default=[])
    p.add_argument("--ca-bundle",type=Path)
    p.add_argument("--spki-pin",help="Independently verified curl sha256// pin")
    p.add_argument("--body-sha256")
    p.add_argument("--authorized-proxy",action="append",default=[])
    p.add_argument("--repeats",type=int,default=3)
    a=p.parse_args()
    try:
        import re
        u=urlsplit(a.url)
        if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment:
            raise ValueError("HTTPS URL without credentials or fragment required")
        dns_name(u.hostname)
        if not 1 <= (u.port or 443) <= 65535:
            raise ValueError("Invalid port")
        ips=sorted({str(ipaddress.ip_address(ip)) for ip in a.ip})
        if len(ips)>16 or len(a.authorized_proxy)>4 or not 2<=a.repeats<=5:
            raise ValueError("Invalid test budget")
        validate_proxy_urls(a.authorized_proxy)
        if a.spki_pin and not re.fullmatch(r"sha256//[A-Za-z0-9+/]{43}=",a.spki_pin):
            raise ValueError("Invalid SPKI pin")
        if a.body_sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}",a.body_sha256):
            raise ValueError("Invalid body SHA-256")
        if a.ca_bundle and not a.ca_bundle.is_file():
            raise ValueError("CA bundle unavailable")
    except ValueError as e:
        p.error(str(e))
    ev=Evidence(a.output)
    status="FAILED"
    try:
        ca=None
        if a.ca_bundle:
            ca=ev.root/"recovery-ca.pem"
            ca.write_bytes(a.ca_bundle.read_bytes())
        result=recover(ev,a.url,ips,ca,a.spki_pin,
            a.body_sha256.lower() if a.body_sha256 else None,a.authorized_proxy,a.repeats)
        status="COLLECTED"
        print(result["explanation"])
        return 0 if result["recommended_route"] else 2
    except KeyboardInterrupt:
        status="INTERRUPTED"
        return 130
    finally:
        ev.seal(status)

if __name__=="__main__":
    raise SystemExit(main())
