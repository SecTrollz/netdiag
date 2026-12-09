#!/usr/bin/env python3
"""netdiag.py - layered, no-root diagnosis of one HTTPS destination.

Standard library only. Written for Python 3.15; runs on 3.9 and newer.
Runs on Windows 10/11, macOS, Linux and Termux.

PAC: fetched and hashed everywhere. Routes are evaluated only when `node` is on PATH
with pac-resolver and quickjs-emscripten installed under NODE_PATH; otherwise UNKNOWN.

Usage:  python netdiag.py https://host/path [pac-url-or-file]
Output: ~/network-forensics/<timestamp>/ (report.txt, evidence.json)
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import errno
import hashlib
import http.client
import ipaddress
import json
import os
import random
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

CONTROL_URL = "https://example.com/"
CONTROL_HOST = "example.com"
CONTROL_TCP = [("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)]
RESOLVERS = ["8.8.8.8", "9.9.9.11", "1.0.0.2"]
DOH = [("cloudflare-dns.com", "1.1.1.1", "/dns-query"), ("dns.google", "8.8.8.8", "/resolve")]
LAYERS = ["LOCAL", "DNS", "TCP", "TLS", "HTTP", "PAC"]
NOPROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
WIN_ERR = {10060: "TIMEOUT", 10061: "ECONNREFUSED", 10051: "ENETUNREACH",
           10065: "EHOSTUNREACH", 10054: "ECONNRESET", 11001: "HOST_NOT_FOUND"}
PAC_JS = r"""
const fs = require("fs");
const { createPacResolver } = require("pac-resolver");
const { getQuickJS } = require("quickjs-emscripten");
(async () => {
  const [, , file, ...urls] = process.argv;
  const find = createPacResolver(await getQuickJS(), fs.readFileSync(file, "utf8"));
  const out = {};
  for (const u of urls) out[u] = String(await find(u));
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(String((e && e.message) || e)); process.exit(1); });
"""

FINDINGS: list[tuple[int, str, str, str]] = []
LOG = None


def say(msg: str = "") -> None:
    print(msg, flush=True)
    if LOG:
        LOG.write(msg + "\n")
        LOG.flush()


def finding(layer: str, level: str, code: str, text: str) -> None:
    FINDINGS.append((LAYERS.index(layer), level, code, text))
    say(f"[{level}][{layer}] {code}: {text}")


def is_sink(ip: str) -> bool:
    return ip in ("0.0.0.0", "::", "::1") or ip.startswith("127.")


def errname(e: OSError) -> str:
    w = getattr(e, "winerror", None)
    if w in WIN_ERR:
        return WIN_ERR[w]
    if e.errno in errno.errorcode:
        return errno.errorcode[e.errno]
    return type(e).__name__


def is_literal(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


# ---------- TCP ----------
def tcp(ip: str, port: int, timeout: float = 8) -> dict:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    t0 = time.monotonic()
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            return {"ok": True, "ms": round((time.monotonic() - t0) * 1000)}
        except socket.timeout:
            return {"ok": False, "error": "TIMEOUT"}
        except OSError as e:
            return {"ok": False, "error": errname(e)}


def control_layer() -> bool:
    say("== LOCAL ==")
    with cf.ThreadPoolExecutor(3) as ex:
        res = list(zip(CONTROL_TCP, ex.map(lambda a: tcp(*a), CONTROL_TCP)))
    say("control TCP: " + ", ".join(f"{ip}:{p}={'OK' if r['ok'] else r['error']}" for (ip, p), r in res))
    net_ok = any(r["ok"] for _, r in res)
    if not net_ok:
        finding("LOCAL", "WARN", "NO_DIRECT_INTERNET", "no control host reachable directly; only a PAC path can work")
    return net_ok


def tcp_layer(ips: list[str], port: int) -> dict[str, dict]:
    say(f"== TCP {port} ==")
    addrs = [i for i in ips if ":" not in i][:8] + [i for i in ips if ":" in i][:8]
    if not addrs:
        return {}
    with cf.ThreadPoolExecutor(8) as ex:
        res = dict(zip(addrs, ex.map(lambda i: tcp(i, port), addrs)))
    for ip in addrs:
        r = res[ip]
        say(f"{ip:42} {port} {('OK %dms' % r['ms']) if r['ok'] else r['error']}")
    return res


def port80_probe(ips: list[str], port: int, net_ok: bool) -> None:
    up = [ip for ip in ips[:4] if tcp(ip, 80)["ok"]]
    if up:
        finding("TCP", "PROBLEM", "PORT443_FILTERED_HOST_UP",
                f"{up[0]} answers TCP/80 but drops TCP/{port}. Server firewall or path filter; "
                "run from a second network to locate the block [confidence HIGH]")
    elif net_ok:
        finding("TCP", "PROBLEM", "IP_UNREACHABLE",
                f"all addresses fail TCP/{port} while control hosts connect [confidence HIGH]")


# ---------- DNS ----------
def _qname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"


def _skip(b: bytes, i: int) -> int:
    while True:
        n = b[i]
        if n == 0:
            return i + 1
        if n & 0xC0:
            return i + 2
        i += n + 1


def _recvn(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def _parse(resp: bytes, tid: int, qtype: int) -> tuple[str, list[str]]:
    if len(resp) < 12:
        return "NO_RESPONSE", []
    rid, flags, qd, an = struct.unpack(">HHHH", resp[:8])
    if rid != tid:
        return "BAD_ID", []
    rcode = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(flags & 0xF, f"RCODE{flags & 0xF}")
    i = 12
    for _ in range(qd):
        i = _skip(resp, i) + 4
    ips = []
    for _ in range(an):
        i = _skip(resp, i)
        t, _cls, _ttl, rdl = struct.unpack(">HHIH", resp[i:i + 10])
        i += 10
        if t == qtype and t in (1, 28):
            fam = socket.AF_INET if t == 1 else socket.AF_INET6
            ips.append(socket.inet_ntop(fam, resp[i:i + rdl]))
        i += rdl
    return rcode, ips


def dns_udp(name: str, qtype: int, server: str, use_tcp: bool, timeout: float = 4):
    tid = random.randrange(1, 65535)
    msg = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack(">HH", qtype, 1)
    try:
        if use_tcp:
            with socket.create_connection((server, 53), timeout) as s:
                s.sendall(struct.pack(">H", len(msg)) + msg)
                n = struct.unpack(">H", _recvn(s, 2))[0]
                resp = _recvn(s, n)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(msg, (server, 53))
                resp = s.recv(4096)
    except socket.timeout:
        return "NO_RESPONSE", []
    except OSError as e:
        return f"ERR_{errname(e)}", []
    try:
        return _parse(resp, tid, qtype)
    except (IndexError, struct.error):
        return "MALFORMED", []


class PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a fixed IP while SNI and certificate checks use `sni`."""

    def __init__(self, sni: str, ip: str, port: int = 443, timeout: float = 15):
        super().__init__(sni, port, timeout=timeout, context=ssl.create_default_context())
        self._pin = ip

    def connect(self):
        raw = socket.create_connection((self._pin, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def doh(name: str, qtype: int, sni: str, ip: str, path: str) -> tuple[str, list[str]]:
    c = PinnedHTTPS(sni, ip, timeout=10)
    try:
        qt = "A" if qtype == 1 else "AAAA"
        c.request("GET", f"{path}?name={name}&type={qt}", headers={"accept": "application/dns-json"})
        j = json.loads(c.getresponse().read())
        rcode = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(j.get("Status"), f"STATUS{j.get('Status')}")
        return rcode, [a["data"] for a in j.get("Answer", []) if a.get("type") == qtype]
    except Exception as e:
        return f"ERR:{type(e).__name__}", []
    finally:
        c.close()


def system_resolve(host: str) -> dict[str, list[str] | str]:
    out: dict[str, list[str] | str] = {}
    for label, fam in (("A", socket.AF_INET), ("AAAA", socket.AF_INET6)):
        try:
            out[label] = sorted({a[4][0] for a in socket.getaddrinfo(host, None, fam, socket.SOCK_STREAM)})
        except socket.gaierror as e:
            out[label] = f"ERR{e.errno}"
    return out


def dns_layer(host: str) -> list[str]:
    say("== DNS ==")
    with cf.ThreadPoolExecutor(16) as ex:
        plain_f = {(srv, qt, tc): ex.submit(dns_udp, host, qt, srv, tc)
                   for srv in RESOLVERS for qt in (1, 28) for tc in (False, True)}
        doh_f = {(sni, qt): ex.submit(doh, host, qt, sni, ip, path)
                 for sni, ip, path in DOH for qt in (1, 28)}
        plain = {k: f.result() for k, f in plain_f.items()}
        dohr = {k: f.result() for k, f in doh_f.items()}
    sysres = system_resolve(host)

    seen: dict[str, set[str]] = {}
    plain_ips: set[str] = set()
    doh_ips: set[str] = set()
    sys_ips: set[str] = set()
    sinks: set[str] = set()

    def row(label: str, rc: str, ips: list[str]) -> None:
        say(f"{label:30} {rc:12} {','.join(ips)}")

    for (srv, qt, tc), (rc, ips) in plain.items():
        row(f"plain {srv} {'A' if qt == 1 else 'AAAA'} {'tcp' if tc else 'udp'}", rc, ips)
        for ip in ips:
            seen.setdefault(ip, set()).add(f"plain/{srv}")
            (sinks if is_sink(ip) else plain_ips).add(ip)
    for (sni, qt), (rc, ips) in dohr.items():
        row(f"doh {sni} {'A' if qt == 1 else 'AAAA'}", rc, ips)
        for ip in ips:
            seen.setdefault(ip, set()).add(f"doh/{sni}")
            (sinks if is_sink(ip) else doh_ips).add(ip)
    for label, v in sysres.items():
        if isinstance(v, str):
            row(f"system {label}", v, [])
            continue
        row(f"system {label}", "NOERROR" if v else "NODATA", v)
        for ip in v:
            seen.setdefault(ip, set()).add("system")
            (sinks if is_sink(ip) else sys_ips).add(ip)

    real = plain_ips | doh_ips | sys_ips
    nxdomain = any(rc == "NXDOMAIN" for rc, _ in dohr.values())
    if sinks and real:
        srcs = sorted({s for ip in sinks for s in seen.get(ip, ())})
        finding("DNS", "PROBLEM", "DNS_SINKHOLED_BY_DEVICE",
                f"{sorted(sinks)} from {srcs} while other sources return real addresses. "
                "This device's own resolution (Private DNS, VPN or DNS filter, blocklist) blocks the name [confidence HIGH]")
    elif not real and nxdomain:
        finding("DNS", "PROBLEM", "DNS_NXDOMAIN_CONFIRMED",
                "DoH also says the name does not exist: genuine NXDOMAIN [confidence HIGH]")
    elif not real:
        finding("DNS", "PROBLEM", "DNS_NO_ANSWERS", "no source returned an address [confidence MEDIUM]")
    elif doh_ips and not plain_ips:
        finding("DNS", "PROBLEM", "DNS_FILTERED",
                "DoH answers but no plain resolver does: this network's DNS path filters the name [confidence HIGH]")
    elif plain_ips and doh_ips and not (plain_ips & doh_ips):
        finding("DNS", "WARN", "DNS_ANSWER_MISMATCH",
                "plain and DoH return disjoint addresses (CDN steering or tampering; TCP/TLS decide)")
    else:
        finding("DNS", "OK", "DNS_OK", f"{len(real)} address(es) resolved consistently")
    return sorted(real)


# ---------- TLS ----------
def tls_probe(ip: str, port: int, sni: str, verify: bool, timeout: float = 10) -> dict:
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = None
    try:
        raw = socket.create_connection((ip, port), timeout)
        with ctx.wrap_socket(raw, server_hostname=sni) as s:
            der = s.getpeercert(binary_form=True) or b""
            return {"ok": True, "version": s.version(), "sha256": hashlib.sha256(der).hexdigest()[:16]}
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "error": "CERT_VERIFY_FAILED", "detail": e.verify_message or str(e)}
    except ssl.SSLError as e:
        return {"ok": False, "error": "TLS_ERROR", "detail": str(e)[:160]}
    except socket.timeout:
        return {"ok": False, "error": "TIMEOUT"}
    except OSError as e:
        return {"ok": False, "error": errname(e)}
    finally:
        if raw is not None:
            raw.close()


def tls_layer(host: str, reach: list[str], port: int) -> None:
    say("== TLS ==")
    variants = {"sni_host": (host, False), "sni_control": (CONTROL_HOST, False), "verified": (host, True)}
    out: dict[str, dict] = {}
    with cf.ThreadPoolExecutor(8) as ex:
        jobs = {(ip, n): ex.submit(tls_probe, ip, port, sni, v)
                for ip in reach[:4] for n, (sni, v) in variants.items()}
        for (ip, n), f in jobs.items():
            out.setdefault(ip, {})[n] = f.result()
    for ip, m in out.items():
        say(f"-- {ip}")
        for n, r in m.items():
            if r["ok"]:
                say(f"   {n:12} OK {r['version']} sha256={r['sha256']}")
            else:
                say(f"   {n:12} {r['error']} {r.get('detail', '')}")

    before = len(FINDINGS)
    for ip, m in out.items():
        a, b, c = m["sni_host"], m["sni_control"], m["verified"]
        if not a["ok"] and b["ok"]:
            if a["error"] in ("TIMEOUT", "ECONNRESET", "ECONNREFUSED") or "eof" in a.get("detail", "").lower():
                finding("TLS", "PROBLEM", "SNI_BLOCKING",
                        f"{ip} completes TLS with SNI {CONTROL_HOST} but dies with SNI {host} "
                        f"({a['error']}) [confidence HIGH]")
            else:
                finding("TLS", "WARN", "SERVER_REJECTS_SNI",
                        f"{ip} rejects SNI {host} ({a['error']}) but accepts another name")
        elif not a["ok"]:
            finding("TLS", "PROBLEM", "TLS_FAILS_ALL_VARIANTS",
                    f"{ip}: no SNI variant completes TLS [confidence MEDIUM]")
        elif not c["ok"]:
            finding("TLS", "PROBLEM", "CERT_INVALID",
                    f"{ip}: handshake works but certificate is not trusted for {host} "
                    f"({c.get('detail', c['error'])}) [confidence HIGH]")
    if len(FINDINGS) == before:
        finding("TLS", "OK", "TLS_OK", "handshake completes with a trusted certificate")


# ---------- HTTP ----------
def http_system(url: str) -> dict:
    try:
        with NOPROXY.open(url, timeout=15) as r:
            r.read(256)
            return {"ok": True, "http": r.status, "reached": True}
    except urllib.error.HTTPError as e:
        return {"ok": False, "http": e.code, "reached": True}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:120]}"}


def http_pinned(host: str, ip: str, port: int, path: str) -> dict:
    c = PinnedHTTPS(host, ip, port=port)
    try:
        c.request("GET", path, headers={"User-Agent": "netdiag/1"})
        r = c.getresponse()
        r.read(256)
        return {"ok": 200 <= r.status < 400, "http": r.status, "reached": True}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {str(e)[:120]}"}
    finally:
        c.close()


def http_layer(url: str, host: str, port: int, path: str, reach: list[str]) -> None:
    say("== HTTP ==")
    sysr = http_system(url)
    say(f"system DNS: {sysr}")
    with cf.ThreadPoolExecutor(8) as ex:
        pinned = dict(zip(reach, ex.map(lambda ip: http_pinned(host, ip, port, path), reach)))
    for ip, r in pinned.items():
        say(f"pinned {ip}: {r}")
    results = [sysr, *pinned.values()]
    if any(r.get("ok") for r in results):
        finding("HTTP", "OK", "HTTP_OK", "request succeeds")
    elif any(r.get("reached") for r in results):
        finding("HTTP", "WARN", "HTTP_STATUS_ERROR",
                "server answered with an error status: application-level, not connectivity")
    else:
        finding("HTTP", "PROBLEM", "HTTP_FAILS_AFTER_TCP", "TCP and TLS may work but HTTPS requests fail")


# ---------- PAC ----------
def load_pac(src: str) -> bytes:
    if os.path.exists(src):
        return Path(src).read_bytes()
    with NOPROXY.open(src, timeout=30) as r:
        return r.read()


def eval_pac(pac: Path, urls: list[str]) -> tuple[dict | None, str | None]:
    node = shutil.which("node")
    if not node:
        return None, "node not installed"
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(PAC_JS)
        js = f.name
    env = os.environ.copy()
    env.setdefault("NODE_PATH", str(Path.home() / "netdiag-pac" / "node_modules"))
    try:
        p = subprocess.run([node, js, str(pac), *urls], capture_output=True, text=True, timeout=60, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)
    finally:
        os.unlink(js)
    if p.returncode != 0:
        lines = [l.strip() for l in p.stderr.splitlines() if l.strip()]
        msg = next((l for l in lines if l.startswith("Error:")), lines[-1] if lines else "node failed")
        return None, msg[:200]
    return json.loads(p.stdout), None


def parse_routes(raw: str) -> list[tuple[str, str]]:
    out = []
    for part in raw.split(";"):
        bits = part.split(None, 1)
        if bits:
            out.append((bits[0].upper(), bits[1].strip() if len(bits) > 1 else ""))
    return out


def _read_head(s: socket.socket) -> bytes:
    buf = b""
    while b"\r\n" not in buf and len(buf) < 8192:
        chunk = s.recv(1024)
        if not chunk:
            break
        buf += chunk
    return buf.split(b"\r\n", 1)[0]


def via_proxy(endpoint: str, host: str, path: str, port: int = 443, timeout: float = 15) -> dict:
    ph, _, pp = endpoint.rpartition(":")
    try:
        s = socket.create_connection((ph.strip("[]"), int(pp)), timeout)
    except (OSError, ValueError) as e:
        return {"ok": False, "stage": "proxy_tcp",
                "error": errname(e) if isinstance(e, OSError) else "BAD_ENDPOINT"}
    try:
        s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        code = int(_read_head(s).split(b" ")[1])
        if code != 200:
            return {"ok": False, "stage": "connect", "http": code}
        t = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        t.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: netdiag/1\r\n"
                  f"Connection: close\r\n\r\n".encode())
        return {"ok": True, "http": int(_read_head(t).split(b" ")[1])}
    except Exception as e:
        return {"ok": False, "stage": "tunnel", "error": f"{type(e).__name__}: {str(e)[:100]}"}
    finally:
        s.close()


def pac_layer(src: str, target: str, run: Path, host: str, path: str) -> None:
    if not src:
        say("No PAC supplied.")
        return
    say("== PAC ==")
    try:
        data = load_pac(src)
    except Exception as e:
        finding("PAC", "PROBLEM", "PAC_FETCH_FAILED", f"{type(e).__name__}: {str(e)[:120]}")
        return
    say(f"PAC: {len(data)} bytes sha256={hashlib.sha256(data).hexdigest()[:16]}")
    if b"FindProxyForURL" not in data:
        finding("PAC", "PROBLEM", "PAC_INVALID",
                f"no FindProxyForURL (starts {data[:60]!r}): captive portal or error page? [confidence HIGH]")
        return
    pac_file = run / "proxy.pac"
    pac_file.write_bytes(data)
    results, err = eval_pac(pac_file, [target, CONTROL_URL])
    if results is None:
        finding("PAC", "WARN", "PAC_NOT_EVALUATED",
                f"routes not evaluated ({err}); route choice UNKNOWN. Needs node, pac-resolver, quickjs-emscripten")
        return
    say(f"PAC for target : {results[target]}")
    say(f"PAC for control: {results[CONTROL_URL]}")
    for d, ep in dict.fromkeys(parse_routes(results[target])):
        if d == "DIRECT":
            continue
        if d != "PROXY":
            say(f"{d} {ep}: not tested in this version")
            continue
        t = via_proxy(ep, host, path)
        c = via_proxy(ep, CONTROL_HOST, "/")
        say(f"PROXY {ep}: target={t} control={c}")
        if t.get("ok"):
            finding("PAC", "OK", "PROXY_OK", f"{ep} reaches the target (HTTP {t.get('http')})")
        elif c.get("ok"):
            finding("PAC", "PROBLEM", "PROXY_DEST_SPECIFIC_FAILURE",
                    f"{ep} reaches control but not target ({t.get('stage')}): proxy or beyond blocks this destination [confidence HIGH]")
        elif t.get("stage") == "proxy_tcp":
            finding("PAC", "PROBLEM", "PROXY_UNREACHABLE", f"{ep} refuses TCP ({t.get('error')}) [confidence HIGH]")
        else:
            finding("PAC", "PROBLEM", "PROXY_BROKEN",
                    f"{ep} connects but fails both target and control [confidence MEDIUM]")


# ---------- verdict ----------
def verdict(run: Path) -> None:
    say("")
    say("== VERDICT ==")
    probs = sorted(f for f in FINDINGS if f[1] == "PROBLEM")
    if probs:
        _, _, code, text = probs[0]
        say(f"PRIMARY (earliest failing layer): {code} - {text}")
        if len(probs) > 1:
            say("Also: " + ", ".join(p[2] for p in probs[1:]))
    else:
        say("No network-path fault found from this device.")
    say("Cannot prove from here: which party drops packets. Run from a second network to place the block.")
    (run / "evidence.json").write_text(json.dumps(
        [{"layer": LAYERS[i], "level": lv, "code": c, "text": t} for i, lv, c, t in FINDINGS],
        indent=2), encoding="utf-8")
    say(f"Evidence: {run / 'evidence.json'}")


def main() -> None:
    global LOG
    ap = argparse.ArgumentParser(description="Layered no-root diagnosis of one HTTPS destination.")
    ap.add_argument("target", nargs="?", default="", help="https://host/path (asked for if omitted)")
    ap.add_argument("pac", nargs="?", default="", help="PAC URL or local file (optional)")
    args = ap.parse_args()
    if not args.target:
        args.target = input("Exact HTTPS destination URL: ").strip()
    if not args.pac:
        args.pac = input("PAC URL or file (Enter to skip): ").strip()
    u = urlparse(args.target)
    if u.scheme != "https" or not u.hostname:
        ap.error("destination must be an https:// URL")
    host, port = u.hostname, u.port or 443
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")

    run = Path.home() / "network-forensics" / time.strftime("%Y%m%d-%H%M%S")
    run.mkdir(parents=True, exist_ok=True)
    LOG = open(run / "report.txt", "a", encoding="utf-8")
    say(f"Target: {args.target}\nPAC   : {args.pac or '<none>'}\nOutput: {run}")

    net_ok = control_layer()
    literal = is_literal(host)
    if literal:
        ips = [host]
        say("IP literal: DNS skipped.")
    else:
        ips = dns_layer(host)

    tcp_res = tcp_layer(ips, port)
    reach = [ip for ip, r in tcp_res.items() if r["ok"]]
    if tcp_res and not reach:
        port80_probe(list(tcp_res), port, net_ok)
    elif tcp_res and len(reach) < len(tcp_res):
        finding("TCP", "WARN", "TCP_PARTIAL", f"reachable: {reach}")
    elif reach:
        finding("TCP", "OK", "TCP_OK", f"port {port} connects to {reach}")

    if reach:
        if literal:
            say("IP literal: SNI matrix skipped.")
        else:
            tls_layer(host, reach, port)
        http_layer(args.target, host, port, path, reach)

    pac_layer(args.pac, args.target, run, host, path)
    verdict(run)
    LOG.close()


if __name__ == "__main__":
    main()
