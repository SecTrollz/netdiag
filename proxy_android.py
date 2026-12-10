"""Round 6: read-only Android configuration and explicit proxy path diagnostics."""
import argparse
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit
from dns_evidence import Evidence, digest
from execution import checkpoint

def https_url(value):
    u = urlsplit(value)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.fragment:
        raise ValueError("HTTPS URL without credentials or fragment required")
    return value

def routes(raw):
    result = []
    for position, token in enumerate(raw.split(";")):
        token = token.strip()
        if not token:
            continue
        fields = token.split()
        kind = fields[0].upper()
        item = {"position": position, "directive": kind, "raw": token}
        if kind == "DIRECT" and len(fields) == 1:
            item["status"] = "SUPPORTED"
        elif kind in ("PROXY", "HTTP", "HTTPS", "SOCKS", "SOCKS4", "SOCKS5") and len(fields) == 2:
            try:
                u = urlsplit("//"+fields[1])
                if not u.hostname or not u.port or u.username or u.password or u.path or u.query or u.fragment:
                    raise ValueError("invalid endpoint")
                host = u.hostname
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
                        raise ValueError("invalid hostname")
                item.update(status="SUPPORTED", endpoint=fields[1], host=host, port=u.port)
            except ValueError:
                item["status"] = "INVALID"
        else:
            item["status"] = "UNSUPPORTED"
        result.append(item)
    return result

def collect_pac(ev, source, expected):
    path = ev.root / "proxy.pac"
    info = {"source": str(source), "status": "NOT_COLLECTED"}
    if source.startswith("https://"):
        https_url(source)
        rec, _ = ev.run("pac-fetch", ["curl", "-q", "--noproxy", "*",
            "--proto", "=https", "--fail", "--silent", "--show-error",
            "--max-filesize", "1048576", "--connect-timeout", "8", "--max-time", "20",
            "--output", str(path.resolve()), "--write-out", "%{json}", source])
        info["record"] = rec["id"]
        if rec.get("exit") != 0:
            info["status"] = "FETCH_FAILED"
            return info
    else:
        local = Path(source)
        if not local.is_file() or local.stat().st_size > 1048576:
            info["status"] = "LOCAL_FILE_UNAVAILABLE"
            return info
        path.write_bytes(local.read_bytes())
    info.update(file=path.name, sha256=digest(path), bytes=path.stat().st_size,
                status="COLLECTED", expected_sha256=expected)
    if expected:
        info["integrity"] = "MATCH" if expected.lower()==info["sha256"] else "MISMATCH"
    else:
        info["integrity"] = "NO_INDEPENDENT_REFERENCE"
    info["contains_entrypoint"] = b"FindProxyForURL" in path.read_bytes()
    info["evaluation"] = "NOT_EXECUTED"
    return info

def test_route(ev, route, target, index):
    kind = route["directive"]
    schemes = {"PROXY":"http", "HTTP":"http", "HTTPS":"https",
               "SOCKS":"socks4a", "SOCKS4":"socks4", "SOCKS5":"socks5h"}
    base = ["curl", "-q", "--proto", "=https", "--silent", "--show-error",
            "--connect-timeout", "8", "--max-time", "20", "--max-filesize", "1048576",
            "--output", os.devnull, "--write-out", "%{json}"]
    if kind == "DIRECT":
        base += ["--noproxy", "*"]
    else:
        base += ["--noproxy", "", "--proxy", schemes[kind]+"://"+route["endpoint"]]
    observations = {}
    for label, url in (("target", target), ("control", "https://example.com/")):
        rec, raw = ev.run("proxy-%d-%s"%(index,label), base+[url])
        item = {"record": rec["id"], "execution": rec["status"]}
        try:
            data = json.loads(raw)
            for key in ("http_code", "http_connect", "remote_ip", "remote_port",
                        "local_ip", "ssl_verify_result", "proxy_ssl_verify_result",
                        "time_connect", "time_appconnect", "time_total", "exitcode"):
                item[key] = data.get(key)
            item["status"] = ("PROXY_AUTH_REQUIRED" if data.get("http_connect")==407 else
                "HTTPS_RESPONSE" if rec.get("exit")==0 and data.get("http_code",0)>0 else "NOT_ESTABLISHED")
        except (ValueError, TypeError):
            item["status"] = "UNVERIFIED"
        observations[label] = item
    return observations

def android(ev, serial=None, elevated=False):
    # Explicit serial selection only. No pairing, root acquisition or configuration writes.
    prefix = ["adb", "-s", serial, "shell"] if serial else []
    probes = {
        "private_dns_mode": ["settings","get","global","private_dns_mode"],
        "private_dns_specifier": ["settings","get","global","private_dns_specifier"],
        "http_proxy": ["settings","get","global","http_proxy"],
        "proxy_host": ["settings","get","global","global_http_proxy_host"],
        "proxy_port": ["settings","get","global","global_http_proxy_port"],
        "proxy_pac": ["settings","get","global","global_http_proxy_pac"],
        "always_on_vpn": ["settings","get","secure","always_on_vpn_app"],
        "vpn_lockdown": ["settings","get","secure","always_on_vpn_lockdown"],
        "connectivity": ["dumpsys","connectivity"],
        "device_owners": ["dpm","list-owners"],
    }
    if elevated:
        probes.update(device_policy=["dumpsys","device_policy"],
                      routes=["ip","route","show","table","all"],
                      routes6=["ip","-6","route","show","table","all"])
    out = {}
    for label, argv in probes.items():
        rec, raw = ev.run("android-"+label, prefix+argv, timeout=15)
        status = rec["status"]
        if re.search(r"permission denial|permission denied|securityexception|not permitted", raw, re.I):
            status = "DENIED"
        out[label] = {"record":rec["id"],"status":status}
    return {"mode":"adb" if serial else "local", "probes":out,
            "note":"Settings and dumpsys are observations, not proof of another application's actual route."}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--pac", help="Local PAC file or explicit HTTPS URL")
    p.add_argument("--pac-sha256")
    p.add_argument("--pac-result", help="Ordered result from a trusted PAC evaluator")
    p.add_argument("--test-proxies", action="store_true",
                   help="Explicitly authorize requests through supplied proxy endpoints")
    p.add_argument("--adb-serial", help="Existing authorized ADB device serial")
    p.add_argument("--extended-readonly", action="store_true")
    a = p.parse_args()
    try:
        https_url(a.url)
        if a.pac_sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}", a.pac_sha256):
            raise ValueError("Expected SHA-256 must have 64 hex characters")
        if a.adb_serial and not re.fullmatch(r"[A-Za-z0-9_.:\[\]-]+", a.adb_serial):
            raise ValueError("Invalid ADB serial")
    except ValueError as exc:
        p.error(str(exc))
    ev = Evidence(a.output)
    status = "FAILED"
    summary = {"target":a.url, "pac":{"status":"NOT_SUPPLIED"}, "routes":[],
               "android":{}, "limitations":[
                   "PAC route order is not proof of actual client route selection.",
                   "Supplied PAC evaluation is not authenticated by this module.",
                   "No credentials are sent deliberately; no configuration is changed.",
                   "ADB and extended probes depend on existing OS permissions."]}
    path = ev.root/"proxy-android-summary.json"
    try:
        checkpoint(path, summary)
        if a.pac:
            summary["pac"] = collect_pac(ev, a.pac, a.pac_sha256)
        checkpoint(path, summary)
        if a.pac_result:
            summary["routes"] = routes(a.pac_result)
            if len(summary["routes"]) > 16:
                raise ValueError("At most 16 PAC directives per investigation")
            seen = {}
            for i, route in enumerate(summary["routes"]):
                key = (route["directive"], route.get("endpoint"))
                if key in seen:
                    route["duplicate_of"] = seen[key]
                else:
                    seen[key] = i
                    if route["status"]=="SUPPORTED" and (route["directive"]=="DIRECT" or a.test_proxies):
                        route["observations"] = test_route(ev,route,a.url,i)
                checkpoint(path,summary)
        summary["android"] = android(ev,a.adb_serial,a.extended_readonly)
        checkpoint(path,summary)
        status = "COLLECTED"
    except KeyboardInterrupt:
        status = "INTERRUPTED"
    finally:
        ev.seal(status)
    return 0 if status=="COLLECTED" else 1

if __name__=="__main__":
    raise SystemExit(main())
