"""Read-only management evidence and conservative path attribution."""
import argparse
import json
import os
import platform
import re
from pathlib import Path
from dns_evidence import Evidence
from execution import checkpoint

UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


def probes(system, android=False):
    if system == "Windows":
        return [("windows-registration", ["dsregcmd", "/status"]),
                ("windows-tenant-registry", ["reg", "query",
                 r"HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo"])]
    if system == "Darwin":
        return [("apple-enrollment", ["profiles", "status", "-type", "enrollment"]),
                ("apple-enrollment-details", ["profiles", "show", "-type", "enrollment"])]
    if android:
        return [("android-owners", ["dpm", "list-owners"]),
                ("android-owner-fallback", ["cmd", "device_policy", "list-owners"])]
    return []


def identities(label, raw):
    if label == "windows-registration":
        ids=re.findall(r"(?im)^\s*TenantId\s*:\s*("+UUID+r")\s*$",raw)
    elif label == "windows-tenant-registry":
        ids=re.findall(r"(?im)^HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\TenantInfo\\("+UUID+r")\s*$",raw)
    else:
        ids=[]
    return [{"platform":"microsoft","organization_id":x.lower(),
             "status":"LOCAL_REGISTRATION_REPORTED"} for x in sorted(set(ids))]


def observations(label, raw):
    """Extract management indicators only, never treat a DPC package as a tenant ID."""
    rows=[]
    if label.startswith("android-owner"):
        for value in sorted(set(re.findall(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+/[A-Za-z0-9_.$]+",raw))):
            rows.append({"platform":"google","kind":"OWNER_COMPONENT","value":value})
    if label.startswith("apple-enrollment"):
        for key,value in re.findall(r"(?im)^\s*(MDM enrollment|Enrolled via DEP|OrganizationName|Organization Name)\s*[:=]\s*([^\r\n;]+)",raw):
            rows.append({"platform":"apple","kind":key.strip(),"value":value.strip().strip('"')[:256]})
    return rows


def collect(ev, operator, paths):
    operator = operator.strip()
    if not operator or len(operator) > 128 or not operator.isprintable():
        raise ValueError("Supply a printable operator label")
    report = {"operator": operator, "probes": [], "identities": [], "observations":[], "paths": [],
              "limitations": ["Local registration is not independent tenant verification.",
                  "A successful connection is not proof of authorization or physical separation.",
                  "No identity is inferred from a certificate issuer or remote IP."]}
    for label, argv in probes(platform.system(), bool(os.environ.get("ANDROID_ROOT"))):
        rec, raw = ev.run(label, argv, timeout=15)
        status = rec["status"]
        if re.search(r"permission denial|permission denied|securityexception|access is denied", raw, re.I):
            status = "DENIED"
        report["probes"].append({"record": rec["id"], "status": status})
        if status == "OK":
            for item in identities(label,raw):
                item["record"]=rec["id"]
                report["identities"].append(item)
            for item in observations(label,raw):
                item["record"]=rec["id"]
                report["observations"].append(item)
    for route in paths.get("routes", []):
        report["paths"].append({"label": operator + " - " + route["name"],
            "ownership": "NOT_ESTABLISHED",
            "policy_permission": "NOT_ESTABLISHED",
            "eligible": route.get("eligible") is True,
            "recommended": route["name"] == paths.get("recommended_route"),
            "configured_proxy":route.get("configured_proxy"),
            "observed_remote_addresses": sorted({a["remote"] for a in route["attempts"]
                if isinstance(a.get("remote"),str) and a["remote"]}),
            "verified_attempts": sum(a.get("verified") is True for a in route["attempts"]),
            "total_attempts": len(route["attempts"])})
    if not report["probes"]:
        report["probes"].append({"status":"NOT_APPLICABLE","reason":"No supported local management interface detected"})
    report["identity_status"] = ("CONFLICTING_LOCAL_IDENTIFIERS" if len({x["organization_id"] for x in report["identities"]}) > 1
        else "LOCAL_EVIDENCE" if report["identities"] else "UNAVAILABLE")
    checkpoint(ev.root / "path-ownership.json", report)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--operator", required=True)
    p.add_argument("--paths", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    paths = json.loads(args.paths.read_text(encoding="utf-8"))
    ev = Evidence(args.output)
    status = "FAILED"
    try:
        result = collect(ev, args.operator, paths)
        print(json.dumps(result, indent=2))
        status = "COLLECTED"
    finally:
        ev.seal(status)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
