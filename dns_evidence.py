"""Round 3: DNS investigation and byte-preserving evidence collection."""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from execution import checkpoint

RESOLVERS = {
    "cloudflare": ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
    "google": ("8.8.8.8", "dns.google", "/dns-query"),
    "quad9": ("9.9.9.9", "dns.quad9.net", "/dns-query"),
}
TYPES = ("A", "AAAA", "CNAME", "HTTPS", "SVCB", "NS", "SOA", "DS", "DNSKEY")

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

class Evidence:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.records = []
        self.sync("RUNNING")

    def sync(self, status):
        checkpoint(self.root / "index.json", {"status": status, "updated": utc(),
                                               "records": self.records})

    def run(self, label, argv, timeout=25):
        ident = "%04d-%s" % (len(self.records)+1, label)
        out, err = b"", b""
        record = {"id": ident, "argv": argv, "started": utc()}
        start = time.monotonic()
        env = {k: v for k, v in os.environ.items()
               if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
               and k.upper() not in ("NETDIAG_GRAPH_CLIENT_SECRET", "NETDIAG_APPLE_ACCESS_TOKEN",
                             "NETDIAG_ANDROID_ACCESS_TOKEN")}
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=env)
            out, err = p.stdout, p.stderr
            record.update(exit=p.returncode, status="OK" if p.returncode == 0 else "FAILED")
        except subprocess.TimeoutExpired as e:
            out, err = e.stdout or b"", e.stderr or b""
            record.update(status="TIMEOUT")
        except OSError as e:
            record.update(status="UNAVAILABLE", error=str(e))
        for suffix, data in (("stdout", out), ("stderr", err)):
            name = ident + "." + suffix
            (self.root / name).write_bytes(data)
            record[suffix] = name
        record.update(finished=utc(), elapsed_ms=round((time.monotonic()-start)*1000))
        self.records.append(record)
        self.sync("RUNNING")
        return record, out.decode("utf-8", errors="replace")

    def seal(self, status):
        self.sync(status)
        files = sorted(p for p in self.root.rglob("*")
                       if p.is_file() and not p.is_symlink() and p.name != "manifest.json")
        checkpoint(self.root / "manifest.json", {
            "algorithm": "SHA-256", "created": utc(),
            "files": {str(p.relative_to(self.root)): {"sha256": digest(p), "bytes": p.stat().st_size}
                      for p in files}})

def verify(root):
    root = Path(root)
    data = json.loads((root / "manifest.json").read_text())
    expected = data["files"]
    actual = {str(p.relative_to(root)) for p in root.rglob("*")
              if p.is_file() and not p.is_symlink() and p.name != "manifest.json"}
    problems = ["unexpected: "+n for n in sorted(actual-set(expected))]
    for name, info in expected.items():
        p = root / name
        if name not in actual or p.is_symlink() or not p.resolve().is_relative_to(root.resolve()):
            problems.append("missing or unsafe: "+name)
        elif digest(p) != info["sha256"] or p.stat().st_size != info["bytes"]:
            problems.append("changed: "+name)
    return problems

def dns_name(value):
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    if len(name)>253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                                for x in name.split(".")):
        raise ValueError("Invalid DNS hostname")
    return name+"."

def query(ev, label, server, host, rr, options=()):
    argv = ["dig", "-r"]
    if server:
        argv += ["@"+server]
    return ev.run(label, argv+[host, rr, "+dnssec", "+time=4", "+tries=1", *options])

def answer_addresses(text, host, rr, dig_format=True):
    """Extract only target/CNAME-chain address records, not additional data."""
    if rr not in ("A", "AAAA"):
        return []
    if dig_format:
        if not re.search(r"status:\s*NOERROR\b",text):
            return []
        if ";; ANSWER SECTION:" not in text:
            return []
        text=text.split(";; ANSWER SECTION:",1)[1].split("\n;;",1)[0]
    records=[]
    for line in text.splitlines():
        fields=line.split()
        if len(fields)>=5 and not line.lstrip().startswith(";") and fields[2].upper()=="IN":
            records.append((fields[0].lower().rstrip(".")+".",fields[3].upper(),fields[4]))
    names={host.lower().rstrip(".")+"."}
    for _ in range(16):
        expanded=names|{value.lower().rstrip(".")+"." for owner,kind,value in records
                        if owner in names and kind=="CNAME"}
        if expanded==names:
            break
        names=expanded
    addresses=set()
    for owner,kind,value in records:
        if owner in names and kind==rr:
            try:
                addr=ipaddress.ip_address(value)
                if addr.version==(4 if rr=="A" else 6) and addr.is_global:
                    addresses.add(str(addr))
            except ValueError:
                pass
    return sorted(addresses)


def investigate(ev, host, trust_anchor):
    candidates=[]
    # Each query preserves raw command output; AD is a resolver assertion, not local validation.
    for rr in TYPES:
        query(ev, "system-"+rr, None, host, rr)
    for name, (ip, tlsname, path) in RESOLVERS.items():
        for rr in ("A", "AAAA", "HTTPS", "SVCB"):
            for transport, options in (
                ("udp", ("+notcp", "+ignore")),
                ("tcp", ("+tcp",)),
                ("dot", ("+tls", "+tls-ca", "+tls-hostname="+tlsname)),
                ("doh", ("+https="+path, "+tls-ca", "+tls-hostname="+tlsname)),
            ):
                rec, output=query(ev, name+"-"+transport+"-"+rr, ip, host, rr, options)
                if transport in ("dot","doh") and rec.get("exit")==0:
                    for address in answer_addresses(output,host,rr):
                        candidates.append({"ip":address,"source":name+"-"+transport,
                                           "record":rec["id"],"trust":"ENCRYPTED_RESOLVER_RESPONSE"})
    # Iterative delegation evidence is not itself cryptographic validation.
    for rr in ("A", "AAAA", "HTTPS", "DS", "DNSKEY"):
        query(ev, "delegation-"+rr, None, host, rr, ("+trace",))
    # Locate closest enclosing authoritative zone, preserve the discovery queries.
    labels = host.rstrip(".").split(".")
    zone, names = None, []
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])+"."
        rec, output = query(ev, "zone-ns-"+str(i), "9.9.9.9", candidate, "NS")
        names = [line.split()[4].rstrip(".") for line in output.splitlines()
                 if len(line.split()) >= 5 and line.split()[0].lower() == candidate
                 and line.split()[3] == "NS"]
        if names:
            zone = candidate
            break
    authorities = []
    for index, ns in enumerate(sorted(set(names))):
        # Resolver addresses for nameservers are candidates, not authenticated identities.
        for rr in ("A", "AAAA"):
            rec, output = query(ev, "ns-address-"+str(index)+"-"+rr, "9.9.9.9", ns+".", rr)
            for line in output.splitlines():
                fields = line.split()
                if len(fields)<5 or fields[3] != rr:
                    continue
                try:
                    ip = str(ipaddress.ip_address(fields[4]))
                except ValueError:
                    continue
                if not ipaddress.ip_address(ip).is_global:
                    continue
                authorities.append({"name": ns, "address": ip})
    for i, authority in enumerate(authorities):
        for rr in ("A", "AAAA", "CNAME", "HTTPS", "SVCB"):
            query(ev, "authority-"+str(i)+"-"+rr, authority["address"], host, rr,
                  ("+norecurse", "+tcp"))
        if zone:
            query(ev, "authority-key-"+str(i), authority["address"], zone, "DNSKEY",
                  ("+norecurse", "+tcp"))
    validation = {"status": "NOT_RUN", "reason": "delv unavailable"}
    if shutil.which("delv"):
        anchor_args=[]
        validation={"status":"ATTEMPTED","anchor_mode":"TOOL_DEFAULT","records":[]}
        if trust_anchor:
            anchor=Path(trust_anchor)
            copied=ev.root/"trusted-anchor.input"
            shutil.copyfile(anchor,copied)
            anchor_args=["-a",str(copied.resolve())]
            validation.update(anchor_mode="EXPLICIT",anchor_sha256=digest(copied))
        for rr in ("A","AAAA","HTTPS"):
            rec,output=ev.run("local-validation-"+rr,
                ["delv",*anchor_args,"@9.9.9.9",host,rr,"+vtrace"],timeout=45)
            fully=bool(rec.get("exit")==0 and re.search(r"(?im)^;\s*fully validated\s*$",output))
            validation["records"].append({"type":rr,"id":rec["id"],
                "execution_status":rec["status"],"result":"FULLY_VALIDATED" if fully else "REVIEW_REQUIRED"})
            if fully:
                for address in answer_addresses(output,host,rr,dig_format=False):
                    candidates.append({"ip":address,"source":"local-delv","record":rec["id"],
                                       "trust":"DNSSEC_VALIDATED"})
    checkpoint(ev.root / "dns-summary.json", {"host": host, "zone_candidate": zone,
        "authority_candidates": authorities, "local_validation": validation,
        "destination_candidates":candidates,
        "limitations": ["Transport success is not DNSSEC validation.",
                        "Authoritative status and referral authenticity require review.",
                        "Encrypted DNS availability depends on installed dig features.",
                        "No automatic trust-anchor retrieval or replacement."]})

def reverse_evidence(ev, addresses, trust_anchor=None):
    """Collect PTR evidence and validate signed answers with an available trust anchor."""
    rows=[]
    for ip in dict.fromkeys(addresses):
        name=ipaddress.ip_address(ip).reverse_pointer+"."
        row={"ip":ip,"name":name,"queries":[],"validation":"NOT_RUN"}
        for label,server in (("system",None),("quad9","9.9.9.9")):
            rec,_=query(ev,"reverse-"+label,server,name,"PTR")
            row["queries"].append({"source":label,"record":rec["id"],"status":rec["status"]})
        if shutil.which("delv"):
            args=["delv"]
            if trust_anchor:
                args += ["-a",str(Path(trust_anchor).resolve())]
            rec,output=ev.run("reverse-validation",args+["@9.9.9.9",name,"PTR","+vtrace"],timeout=45)
            row["validation_record"]=rec["id"]
            row["validation"]=("FULLY_VALIDATED" if rec.get("exit")==0 and
                re.search(r"(?im)^;\s*fully validated\s*$",output) else "REVIEW_REQUIRED")
            row["anchor_mode"]="EXPLICIT" if trust_anchor else "TOOL_DEFAULT"
        rows.append(row)
    result={"addresses":rows,"note":"PTR records do not establish HTTPS endpoint or organization identity."}
    checkpoint(ev.root/"reverse-dns.json",result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--host")
    parser.add_argument("--trust-anchor", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        problems = verify(args.output)
        print(json.dumps({"ok": not problems, "problems": problems}, indent=2))
        return int(bool(problems))
    if not args.host:
        parser.error("--host required for collection")
    host = dns_name(args.host)
    ev = Evidence(args.output)
    status = "FAILED"
    try:
        investigate(ev, host, args.trust_anchor)
        status = "COLLECTED" if all(r["status"]=="OK" for r in ev.records) else "PARTIAL"
    except KeyboardInterrupt:
        status = "INTERRUPTED"
    finally:
        ev.seal(status)
    print(str(ev.root / "manifest.json"))
    return 0 if status=="COLLECTED" else 1

if __name__ == "__main__":
    raise SystemExit(main())
