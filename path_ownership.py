"""Read-only management evidence and conservative path attribution."""
import argparse
import json
import platform
import re
from pathlib import Path
from dns_evidence import Evidence
from execution import checkpoint

UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


def probes(system, android=False):
    if system == "Windows":
        return [("windows-registration", ["dsregcmd", "/status"])]
    if system == "Darwin":
        return [("apple-enrollment", ["profiles", "status", "-type", "enrollment"])]
    if android:
        return [("android-owners", ["dpm", "list-owners"])]
    return []


def identities(label, raw):
    if label != "windows-registration":
        return []
    return [{"platform": "microsoft", "organization_id": m.group(1).lower(),
             "status": "LOCAL_REGISTRATION_REPORTED"}
            for m in re.finditer(r"(?im)^\s*TenantId\s*:\s*("+UUID+r")\s*$", raw)]


def collect(ev, operator, paths):
    import os
    operator = operator.strip()
    if not operator or len(operator) > 128 or not operator.isprintable():
        raise ValueError("Supply a printable operator label")
    report = {"operator": operator, "probes": [], "identities": [], "paths": [],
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
            report["identities"].extend(identities(label, raw))
    for route in paths.get("routes", []):
        report["paths"].append({"label": operator + " - " + route["name"],
            "ownership": "NOT_ESTABLISHED",
            "policy_permission": "NOT_ESTABLISHED",
            "eligible": route.get("eligible") is True,
            "verified_attempts": sum(a.get("verified") is True for a in route["attempts"]),
            "total_attempts": len(route["attempts"])})
    report["identity_status"] = "LOCAL_EVIDENCE" if report["identities"] else "UNAVAILABLE"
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
