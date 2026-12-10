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
               if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
        try:
            p = subprocess.run(argv, capture_output=True, timeout=timeout, env=env)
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

def investigate(ev, host, trust_anchor):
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
                query(ev, name+"-"+transport+"-"+rr, ip, host, rr, options)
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
    validation = {"status": "NOT_RUN", "reason": "delv or explicit trusted root anchor unavailable"}
    if trust_anchor and shutil.which("delv"):
        anchor = Path(trust_anchor)
        if anchor.is_file():
            copied = ev.root / "trusted-anchor.input"
            shutil.copyfile(anchor, copied)
            validation = {"status": "ATTEMPTED", "anchor_sha256": digest(copied), "records": []}
            for rr in ("A", "AAAA", "HTTPS"):
                rec, output = ev.run("local-validation-"+rr,
                    ["delv", "-a", str(copied.resolve()), "@9.9.9.9", host, rr,
                     "+vtrace"], timeout=45)
                validation["records"].append({"type": rr, "id": rec["id"],
                    "execution_status": rec["status"],
                    "result": "FULLY_VALIDATED" if rec.get("exit")==0 and
                    re.search(r"(?im)^;\s*fully validated\s*$", output) else "REVIEW_REQUIRED"})
    checkpoint(ev.root / "dns-summary.json", {"host": host, "zone_candidate": zone,
        "authority_candidates": authorities, "local_validation": validation,
        "limitations": ["Transport success is not DNSSEC validation.",
                        "Authoritative status and referral authenticity require review.",
                        "Encrypted DNS availability depends on installed dig features.",
                        "No automatic trust-anchor retrieval or replacement."]})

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
