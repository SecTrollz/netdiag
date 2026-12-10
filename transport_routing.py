"""Round 4: transport and routing evidence for explicitly authorized targets."""
import argparse
import concurrent.futures
import errno
import ipaddress
import json
import socket
import statistics
import time
from pathlib import Path
from urllib.parse import urlencode
from dns_evidence import Evidence, utc, digest
from execution import checkpoint

def attempt(ip, port, timeout):
    address = ipaddress.ip_address(ip)
    result = {"ip": ip, "port": port, "started": utc()}
    start = time.monotonic()
    try:
        with socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET,
                           socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            result.update(status="CONNECTED", local=list(sock.getsockname()),
                          peer=list(sock.getpeername()))
    except TimeoutError:
        result["status"] = "TIMEOUT"
    except OSError as exc:
        result.update(status=errno.errorcode.get(exc.errno, "ERROR"),
                      errno=exc.errno, error=str(exc))
    result.update(elapsed_ms=round((time.monotonic()-start)*1000, 3), finished=utc())
    return result

def series(ip, port, repeats, timeout):
    samples = []
    for i in range(repeats):
        samples.append(attempt(ip, port, timeout))
        if i+1 < repeats:
            time.sleep(0.5)
    connected = [s["elapsed_ms"] for s in samples if s["status"]=="CONNECTED"]
    return {"ip": ip, "port": port, "samples": samples,
            "counts": {x: sum(s["status"]==x for s in samples)
                       for x in sorted({s["status"] for s in samples})},
            "median_connected_ms": statistics.median(connected) if connected else None}

def trace(ev, ip, port, index):
    family = "-6" if ":" in ip else "-4"
    results = []
    # Include unsuccessful destinations, regardless of TCP results.
    for kind, argv in (
        ("udp", ["traceroute", family, "-n", "-m", "24", "-q", "1", "-w", "2", ip]),
        ("tcp", ["traceroute", family, "-n", "-T", "-p", str(port), "-m", "24",
                 "-q", "1", "-w", "2", ip]),
        ("fallback", ["tracepath", family, "-n", "-m", "24", ip]),
    ):
        record, output = ev.run("trace-%d-%s"%(index, kind), argv, timeout=65)
        results.append({"method": kind, "record": record["id"], "status": record["status"]})
    return results

def routing(ev, ip, index):
    if not ipaddress.ip_address(ip).is_global:
        return {"status": "NOT_APPLICABLE", "reason": "non-global address"}
    url = "https://stat.ripe.net/data/network-info/data.json?" + urlencode({"resource": ip})
    record, output = ev.run("bgp-"+str(index), ["curl", "-q", "--noproxy", "*",
        "--proto", "=https", "--fail", "--silent", "--show-error",
        "--connect-timeout", "8", "--max-time", "20", url])
    result = {"record": record["id"], "source": url, "status": record["status"]}
    try:
        data = json.loads(output)
        prefix = data["data"]["prefix"]
        if not prefix or ipaddress.ip_address(ip) not in ipaddress.ip_network(prefix):
            raise ValueError("response prefix does not cover target")
        if data.get("status") != "ok":
            raise ValueError("provider did not report success")
        result.update(prefix=prefix, origin_asns=data["data"]["asns"],
                      status="OBSERVED", query_time=data.get("time"))
    except (ValueError, KeyError, TypeError):
        result["status"] = "UNVERIFIED"
    return result

def external_comparison(ev, path, allowed):
    # Import an independently collected measurement, never initiate remote scans.
    raw = Path(path).read_bytes()
    if len(raw)>10_000_000:
        raise ValueError("external evidence exceeds size limit")
    dest = ev.root / "external-measurements.input.json"
    dest.write_bytes(raw)
    records = json.loads(raw)
    if not isinstance(records, list):
        raise ValueError("external measurement input must be a list")
    comparisons = []
    for row in records:
        ip = str(ipaddress.ip_address(row["ip"]))
        port = int(row["port"])
        if (ip, port) not in allowed:
            continue
        comparisons.append({"ip": ip, "port": port, "vantage": str(row["vantage"]),
            "timestamp": str(row["timestamp"]), "status": str(row["status"]),
            "source": str(row["source"])})
    return {"status": "IMPORTED_UNVERIFIED", "sha256": digest(dest), "observations": comparisons,
            "note": "External observations are supplied by operator; authenticity and comparability need verification."}

def investigate(ev, ips, ports, repeats, timeout, lookup, external):
    pairs = [(ip, port) for ip in ips for port in ports]
    state = {"transport": [], "routes": {}, "routing": {}, "external": {"status":"NOT_SUPPLIED"},
             "limitations": ["TCP timeouts do not prove packet drops or identify an actor.",
               "Traceroute silence does not identify the point of failure.",
               "BGP origin is not evidence of responsibility for a connection failure.",
               "Local observations are not independent geographic measurements."]}
    path = ev.root / "transport-summary.json"
    checkpoint(path, state)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(series, ip, port, repeats, timeout) for ip, port in pairs]
        for future in concurrent.futures.as_completed(futures):
            state["transport"].append(future.result())
            checkpoint(path, state)
    for i, ip in enumerate(ips):
        # Trace each requested destination port even when every connect attempt fails.
        for j, port in enumerate(ports):
            state["routes"][ip+":"+str(port)] = trace(ev, ip, port, i*len(ports)+j)
            checkpoint(path, state)
        if lookup:
            state["routing"][ip] = routing(ev, ip, i)
            checkpoint(path, state)
    if external:
        state["external"] = external_comparison(ev, external, set(pairs))
        for remote in state["external"]["observations"]:
            local = next(x for x in state["transport"] if
                         (x["ip"], x["port"])==(remote["ip"], remote["port"]))
            remote["local_counts"] = local["counts"]
        checkpoint(path, state)
    return state

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ip", action="append", required=True)
    p.add_argument("--port", action="append", type=int)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--timeout", type=float, default=5)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--routing-lookup", action="store_true",
                   help="Send public target addresses to RIPEstat for routing metadata")
    p.add_argument("--external-measurements", type=Path)
    args = p.parse_args()
    try:
        ips = sorted({str(ipaddress.ip_address(x)) for x in args.ip})
    except ValueError as exc:
        p.error(str(exc))
    ports = sorted(set(args.port or [443]))
    if not 1<=len(ips)<=16 or not 1<=len(ports)<=8 or not all(1<=x<=65535 for x in ports):
        p.error("Specify up to 16 addresses and 8 authorized destination ports")
    if not 1<=args.repeats<=10 or not 0.5<=args.timeout<=30:
        p.error("Repeats must be 1-10; timeout 0.5-30 seconds")
    ev = Evidence(args.output)
    status = "FAILED"
    try:
        investigate(ev, ips, ports, args.repeats, args.timeout, args.routing_lookup,
                    args.external_measurements)
        status = "COLLECTED"
    except KeyboardInterrupt:
        status = "INTERRUPTED"
    finally:
        ev.seal(status)
    print(str(ev.root / "transport-summary.json"))
    return 0 if status=="COLLECTED" else 1

if __name__ == "__main__":
    raise SystemExit(main())
