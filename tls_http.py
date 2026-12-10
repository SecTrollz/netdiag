"""Round 5: certificate, TLS and HTTPS evidence for authorized destinations."""
import argparse
import hashlib
import ipaddress
import json
import re
import ssl
from pathlib import Path
from urllib.parse import urlsplit
from dns_evidence import Evidence, digest, dns_name
from execution import checkpoint

PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+.*?-----END CERTIFICATE-----", re.S)

def endpoint(ip, port):
    return ("["+ip+"]" if ":" in ip else ip)+":"+str(port)

def tls_args(ip, port, host, variant):
    args = ["openssl", "s_client", "-connect", endpoint(ip, port), "-showcerts", "-alpn", "h2,http/1.1"]
    args += ["-noservername"] if variant=="no-sni" else ["-servername", host]
    if variant=="tls12":
        args += ["-tls1_2"]
    if variant=="tls13":
        args += ["-tls1_3"]
    return args

def collect_chain(ev, index, record):
    raw = (ev.root / record["stdout"]).read_bytes()
    result = []
    for i, pem in enumerate(PEM.findall(raw)):
        path = ev.root / ("chain-%s-%d.pem"%(index,i))
        path.write_bytes(pem+b"\n")
        try:
            der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        except (ValueError, UnicodeError):
            continue
        entry = {"file": path.name, "sha256_der": hashlib.sha256(der).hexdigest()}
        meta, _ = ev.run("cert-meta-%s-%d"%(index,i), ["openssl","x509","-in",
            str(path.resolve()),"-noout","-text","-fingerprint","-sha256"])
        pub, _ = ev.run("cert-key-%s-%d"%(index,i), ["openssl","x509","-in",
            str(path.resolve()),"-noout","-pubkey"])
        if pub.get("exit")==0:
            key, _ = ev.run("spki-%s-%d"%(index,i), ["openssl","pkey","-pubin","-in",
                str((ev.root/pub["stdout"]).resolve()),"-outform","DER"])
            if key.get("exit")==0:
                entry["sha256_spki"] = digest(ev.root/key["stdout"])
        entry["metadata_record"] = meta["id"]
        result.append(entry)
    return result

def trust_args(bundle):
    return ["-CAfile", str(bundle.resolve()), "-no-CApath", "-no-CAstore"] if bundle else []

def investigate(ev, host, port, url, ips, bundle):
    state = {"host": host, "port": port, "results": [],
             "trust_reference": {"mode":"operator_supplied" if bundle else "local_default",
                                 "sha256":digest(bundle) if bundle else None},
             "limitations":["Presented chain is not necessarily the constructed validation chain.",
               "SNI-dependent behavior alone does not establish network filtering.",
               "A supplied CA bundle is independent only if its provenance is independently verified.",
               "No certificate is installed or automatically trusted.",
               "HTTP redirects are recorded, not followed. CT and revocation retrieval are not implemented."]}
    output = ev.root / "tls-http-summary.json"
    checkpoint(output,state)
    for n, ip in enumerate(ips):
        item = {"ip":ip,"handshakes":{},"handshake_details":{},"chains":{},"trust":{},"http":{}}
        state["results"].append(item)
        for variant in ("normal","no-sni","tls12","tls13"):
            rec, _ = ev.run("tls-%d-%s"%(n,variant),tls_args(ip,port,host,variant),timeout=18)
            item["handshakes"][variant] = rec["id"]
            item["chains"][variant] = collect_chain(ev,"%d-%s"%(n,variant),rec)
            chain=item["chains"][variant]
            item["handshake_details"][variant]={"record":rec["id"],"status":rec["status"],
                "exit":rec.get("exit"),"certificate_present":bool(chain),
                "leaf_sha256":chain[0]["sha256_der"] if chain else None,
                "leaf_spki_sha256":chain[0].get("sha256_spki") if chain else None}
            checkpoint(output,state)
        normal=item["handshake_details"]["normal"]
        no_sni=item["handshake_details"]["no-sni"]
        item["sni_comparison"]={"different":any(normal[k]!=no_sni[k] for k in
                ("status","certificate_present","leaf_sha256")),
            "attribution":"NOT_ESTABLISHED",
            "note":"SNI can legitimately affect certificate selection and server behavior."}
        for mode, ca in (("local",None),("reference",bundle)):
            if mode=="reference" and ca is None:
                continue
            args = tls_args(ip,port,host,"normal")+["-verify_return_error","-verify_hostname",host]+trust_args(ca)
            rec, text = ev.run("verify-%d-%s"%(n,mode),args,timeout=18)
            err = (ev.root/rec["stderr"]).read_text(errors="replace")
            verified = rec.get("exit")==0 and bool(re.search(r"Verify return code:\s*0\s*\(ok\)",text))
            item["trust"][mode] = {"record":rec["id"],"status":"VERIFIED" if verified else "NOT_VERIFIED",
                                   "diagnostic":rec["status"]}
            # Only authenticated HTTP requests; no credentials, redirects or insecure mode.
            base = ["curl","-q","--noproxy","*","--proto","=https","--silent","--show-error",
                "--connect-timeout","8","--max-time","20","--max-filesize","1048576",
                "--resolve",host+":"+endpoint(ip,port).rsplit(":",1)[1]+":"+("["+ip+"]" if ":" in ip else ip)]
            if ca:
                base += ["--cacert",str(ca.resolve())]
            headers=ev.root/("http-%d-%s.headers"%(n,mode))
            body=ev.root/("http-%d-%s.body"%(n,mode))
            rec,_ = ev.run("http-%d-%s"%(n,mode),base+["--dump-header",str(headers.resolve()),
                "--output",str(body.resolve()),"--write-out","%{json}",url],timeout=25)
            item["http"][mode]={"record":rec["id"],"status":rec["status"],
                "headers":headers.name if headers.exists() else None,
                "body_sha256":digest(body) if body.exists() else None,
                "body_complete":rec.get("exit")==0}
            checkpoint(output,state)
    return state

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url",required=True)
    p.add_argument("--ip",action="append",required=True)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--ca-bundle",type=Path)
    a=p.parse_args()
    try:
        u=urlsplit(a.url)
        if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment:
            raise ValueError("HTTPS URL without credentials or fragment required")
        host=dns_name(u.hostname).rstrip(".")
        port=u.port or 443
        ips=sorted({str(ipaddress.ip_address(x)) for x in a.ip})
        if not 1<=len(ips)<=16 or not 1<=port<=65535:
            raise ValueError("Invalid address count or port")
        if a.ca_bundle and not a.ca_bundle.is_file():
            raise ValueError("CA bundle is not a file")
    except ValueError as e:
        p.error(str(e))
    ev=Evidence(a.output)
    status="FAILED"
    try:
        bundle=None
        if a.ca_bundle:
            bundle=ev.root/"reference-ca.pem"
            bundle.write_bytes(a.ca_bundle.read_bytes())
        investigate(ev,host,port,a.url,ips,bundle)
        status="COLLECTED"
    except KeyboardInterrupt:
        status="INTERRUPTED"
    finally:
        ev.seal(status)
    return 0 if status=="COLLECTED" else 1

if __name__=="__main__":
    raise SystemExit(main())
