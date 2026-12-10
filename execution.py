"""NetDiag execution infrastructure. Standard library only; no automatic installs."""
import argparse
import datetime
import errno
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

TOOLS = {
    "curl": ("--version",), "openssl": ("version",), "dig": ("-v",),
    "node": ("--version",), "npm": ("--version",),
    "traceroute": ("--version",), "tracepath": ("-V",),
    "ip": ("-Version",), "python": ("--version",)
}

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def diagnostic_environment():
    secret_names = {"NETDIAG_GRAPH_CLIENT_SECRET", "NETDIAG_APPLE_ACCESS_TOKEN",
                    "NETDIAG_ANDROID_ACCESS_TOKEN", "NETDIAG_INCIDENT_TOKEN", "NETDIAG_INBOX_TOKEN"}
    return {key: value for key, value in os.environ.items() if key.upper() not in secret_names}


def execute(argv, timeout=8):
    start = time.monotonic()
    result = {"argv": list(argv), "started": utc()}
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout,
                           text=True, errors="replace", env=diagnostic_environment())
        status = "OK" if p.returncode == 0 else "FAILED"
        if p.returncode and any(x in p.stderr.lower() for x in
                ("permission denied", "operation not permitted", "securityexception")):
            status = "DENIED"
        result.update(status=status, exit=p.returncode, stdout=p.stdout, stderr=p.stderr)
    except subprocess.TimeoutExpired as e:
        def decode(v):
            return v.decode(errors="replace") if isinstance(v, bytes) else (v or "")
        result.update(status="TIMEOUT", stdout=decode(e.stdout), stderr=decode(e.stderr))
    except OSError as e:
        status = {errno.ENOENT: "MISSING", errno.EACCES: "DENIED",
                  errno.EPERM: "DENIED"}.get(e.errno, "ERROR")
        result.update(status=status, errno=e.errno, error=str(e))
    result["elapsed_ms"] = round((time.monotonic()-start)*1000)
    return result

def dependency_inventory():
    out = {}
    for name, args in TOOLS.items():
        path = shutil.which(name)
        entry = {"path": path, "status": "MISSING"}
        if path:
            entry.update(execute([path, *args]))
            try:
                with open(path, "rb") as f:
                    h = hashlib.sha256()
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
                entry["sha256"] = h.hexdigest()
            except OSError as e:
                entry["hash_error"] = str(e)
        out[name] = entry
    return out

def route_source(ip):
    # UDP connect selects a local source without sending a datagram.
    try:
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                           socket.SOCK_DGRAM) as s:
            s.connect((ip, 443))
            return {"status": "OK", "source": s.getsockname()[0],
                    "scope": "kernel source selection only"}
    except OSError as e:
        return {"status": "ERROR", "errno": e.errno, "error": str(e)}

def capabilities():
    probes = {}
    for name, argv in {
        "addresses": ["ip", "addr"],
        "routes4": ["ip", "route"],
        "routes6": ["ip", "-6", "route"],
        "wifi": ["termux-wifi-connectioninfo"],
        "private_dns": ["settings", "get", "global", "private_dns_mode"],
        "proxy": ["settings", "get", "global", "http_proxy"]
    }.items():
        probes[name] = execute(argv)
    return {"platform": platform.platform(), "uid": os.getuid() if hasattr(os, "getuid") else None,
            "probes": probes, "source_selection": {
                ip: route_source(ip) for ip in ("1.1.1.1", "2606:4700:4700::1111")},
            "interfaces": interface_names()}

def interface_names():
    try:
        return {"status": "OK", "names": socket.if_nameindex()}
    except OSError as e:
        return {"status": "ERROR", "error": str(e)}

def checkpoint(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".netdiag-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(value, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    state = {"schema": 1, "started": utc(), "status": "RUNNING", "stages": {}}
    checkpoint(args.output, state)
    try:
        for name, fn in (("capabilities", capabilities), ("dependencies", dependency_inventory)):
            try:
                state["stages"][name] = {"status": "COMPLETE", "data": fn()}
            except Exception as e:
                state["stages"][name] = {"status": "FAILED", "error": str(e)}
            checkpoint(args.output, state)
        state["status"] = ("COMPLETE" if all(x["status"] == "COMPLETE"
                             for x in state["stages"].values()) else "PARTIAL")
    except KeyboardInterrupt:
        state["status"] = "INTERRUPTED"
    finally:
        state["finished"] = utc()
        checkpoint(args.output, state)
    return 0 if state["status"] == "COMPLETE" else 1

if __name__ == "__main__":
    raise SystemExit(main())
