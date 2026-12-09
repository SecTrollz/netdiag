#!/data/data/com.termux/files/usr/bin/bash
# netdiag.sh - no-root network path diagnosis for one HTTPS destination (+ optional PAC)
# Usage: ./netdiag.sh [https://target/path] [PAC_URL_or_file]
set -uo pipefail

TARGET="${1:-}"
PAC_SRC="${2:-}"
[[ -z "$TARGET" ]] && read -rp "Exact HTTPS destination URL: " TARGET
[[ -z "$PAC_SRC" && $# -lt 2 ]] && read -rp "PAC URL or file path (blank = none): " PAC_SRC

if [[ "$TARGET" != https://* ]]; then
    echo "Destination must start with https://"
    exit 1
fi

BASE="$HOME/network-forensics"
RUN="$BASE/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN"
exec > >(tee -a "$RUN/report.txt") 2>&1
TEE_PID=$!

echo "Target : $TARGET"
echo "PAC    : ${PAC_SRC:-<none>}"
echo "Output : $RUN"

# ---------- dependencies (only installs what is missing) ----------
missing=0
for c in curl openssl dig python node npm traceroute; do
    command -v "$c" >/dev/null 2>&1 || missing=1
done
if (( missing )); then
    export DEBIAN_FRONTEND=noninteractive
    PKGS=(curl openssl dnsutils python nodejs-lts traceroute iputils)
    pkg install -y -o Dpkg::Options::=--force-confold "${PKGS[@]}" \
      || { pkg update -y && pkg install -y -o Dpkg::Options::=--force-confold "${PKGS[@]}"; } \
      || echo "[warn] package install failed; continuing with what exists"
fi

# PAC runtime is cached between runs (sandboxed QuickJS evaluator, no vm2)
PAC_HOME="$BASE/pac-runtime"
if command -v npm >/dev/null 2>&1 && [[ ! -d "$PAC_HOME/node_modules/pac-resolver" || ! -d "$PAC_HOME/node_modules/quickjs-emscripten" ]]; then
    mkdir -p "$PAC_HOME"
    npm install --prefix "$PAC_HOME" --no-audit --no-fund pac-resolver@7.0.1 quickjs-emscripten@0.29.2 \
      || echo "[warn] pac-resolver install failed; PAC evaluation will be skipped"
fi
export NODE_PATH="$PAC_HOME/node_modules"

# ---------- PAC evaluator ----------
cat > "$RUN/pac_eval.js" <<'NODE'
const fs = require("fs");
(async () => {
  const [, , pacFile, urlsJson, out] = process.argv;
  const result = { ok: false, results: {} };
  try {
    const { createPacResolver } = require("pac-resolver");
    let q;
    try { q = require(require.resolve("quickjs-emscripten", { paths: [require.resolve("degenerator")] })); }
    catch (e) { q = require("quickjs-emscripten"); }
    const qjs = await q.getQuickJS();
    const find = createPacResolver(qjs, fs.readFileSync(pacFile, "utf8"));
    for (const url of JSON.parse(urlsJson)) {
      const raw = await find(url);
      const routes = String(raw).split(";").map(s => s.trim()).filter(Boolean).map(s => {
        const [d, ...rest] = s.split(/\s+/);
        return { directive: d.toUpperCase(), endpoint: rest.join(" ") };
      });
      result.results[url] = { raw: String(raw), routes };
    }
    result.ok = true;
  } catch (e) {
    result.error = String(e && e.message || e);
  }
  fs.writeFileSync(out, JSON.stringify(result, null, 2));
})();
NODE

# ---------- main diagnostic ----------
cat > "$RUN/diag.py" <<'PY'
import concurrent.futures as cf, errno, hashlib, ipaddress, json, os, re, shutil, socket, ssl, subprocess, sys, time
from urllib.parse import urlparse

RUN, TARGET, PAC_SRC = sys.argv[1], sys.argv[2], sys.argv[3]
u = urlparse(TARGET)
HOST, PORT = u.hostname, (u.port or 443)
try:
    ipaddress.ip_address(HOST); HOST_IS_IP = True
except ValueError:
    HOST_IS_IP = False

CONTROL_URL, CONTROL_SNI = "https://example.com/", "example.com"
CONTROL_TCP = [("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)]
RESOLVERS = ["8.8.8.8", "9.9.9.11", "1.0.0.2", None]  # None = device resolv.conf
DOH = [("cloudflare", "cloudflare-dns.com", "1.1.1.1", "https://cloudflare-dns.com/dns-query?name={h}&type={t}"),
       ("google", "dns.google", "8.8.8.8", "https://dns.google/resolve?name={h}&type={t}")]
PROXYVARS = ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy")
ENV_PROXY = [k for k in os.environ if k.lower() in PROXYVARS]
CLEAN_ENV = {k: v for k, v in os.environ.items() if k.lower() not in PROXYVARS}
MAXP = 8
is_sink = lambda ip: ip in ("0.0.0.0", "::", "::1") or ip.startswith("127.")

E = {"target": TARGET, "host": HOST, "port": PORT, "env_proxy_vars": ENV_PROXY}
F = []  # findings: (layer_order, layer, level, code, text)
LAYERS = ["LOCAL", "DNS", "TCP", "TLS", "HTTP", "PAC"]

def p(*a): print(*a, flush=True)
def hdr(t): p("\n========== %s ==========" % t)
def find(layer, level, code, text): F.append((LAYERS.index(layer), layer, level, code, text))
def save(name, obj): json.dump(obj, open(os.path.join(RUN, name), "w"), indent=2, default=list)

def sh(cmd, timeout=40, inp=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=inp, env=CLEAN_ENV)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", cmd[0] + " not installed"
    except Exception as e:
        return 1, "", str(e)

def bracket(ip): return "[%s]" % ip if ":" in ip else ip

def curl(args, timeout=45):
    rc, o, e = sh(["curl", "-sS", "-o", "/dev/null", "--connect-timeout", "10", "--max-time", "30", "-w", "%{json}"] + args, timeout)
    j = {}
    i = o.find("{")
    if i >= 0:
        try: j = json.loads(o[i:])
        except Exception: pass
    code = int(j.get("http_code", 0) or 0)
    ex = j.get("exitcode", rc)
    ms = lambda k: round(float(j.get(k, 0) or 0) * 1000)
    return {"exit": ex, "http": code, "connect": j.get("http_connect"), "remote": j.get("remote_ip"),
            "local": j.get("local_ip"), "total_ms": ms("time_total"), "dns_ms": ms("time_namelookup"),
            "tcp_ms": ms("time_connect"), "tls_ms": ms("time_appconnect"), "verify": j.get("ssl_verify_result"),
            "err": (j.get("errormsg") or e.strip())[:200], "reached": code > 0, "ok": (ex == 0 and 0 < code < 400)}

CURL_EXIT = {6: "DNS_FAIL", 7: "CONNECT_FAIL", 28: "TIMEOUT", 35: "TLS_HANDSHAKE_FAIL", 52: "EMPTY_REPLY",
             56: "RECV_RESET", 60: "CERT_UNTRUSTED", 97: "PROXY_HANDSHAKE_FAIL", 5: "PROXY_DNS_FAIL"}
def why(r):
    if r["ok"]: return "OK HTTP %s" % r["http"]
    if r["reached"] and r["exit"] == 0: return "REACHED HTTP %s" % r["http"]
    base = CURL_EXIT.get(r["exit"], "EXIT_%s" % r["exit"])
    if r.get("connect") not in (None, 0, 200): base += " (proxy CONNECT %s)" % r["connect"]
    return base

# ===================================================================
hdr("0. LOCAL ENVIRONMENT")
if ENV_PROXY: p("NOTE: proxy env vars are set (%s); they are ignored by every probe below." % ",".join(ENV_PROXY))
loc = {}
for name, cmd in (("ip_addr", ["ip", "addr"]), ("ip_route", ["ip", "route"]), ("ip6_route", ["ip", "-6", "route"]),
                  ("wifi", ["termux-wifi-connectioninfo"])):
    rc, o, e = sh(cmd, 10)
    loc[name] = o.strip() if rc == 0 and o.strip() else "UNAVAILABLE (%s)" % (e.strip()[:80] or "rc=%s" % rc)
    p("-- %s: %s" % (name, loc[name][:400]))
p("(Android blocks netlink/route reads for apps on newer versions; 'UNAVAILABLE' is not a network fault.)")
E["local"] = loc

def tcp(ip, port, timeout=8):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(timeout); t = time.time()
    try:
        s.connect((ip, port)); return {"ok": True, "ms": round((time.time() - t) * 1000)}
    except socket.timeout:
        return {"ok": False, "error": "TIMEOUT"}
    except OSError as e:
        return {"ok": False, "error": errno.errorcode.get(e.errno, str(e))}
    finally:
        s.close()

with cf.ThreadPoolExecutor(MAXP) as ex:
    ctl_tcp = list(ex.map(lambda a: {"ip": a[0], "port": a[1], **tcp(a[0], a[1])}, CONTROL_TCP))
ctl_http = curl(["--noproxy", "*", CONTROL_URL])
p("Control TCP :", ", ".join("%s:%s=%s" % (c["ip"], c["port"], "OK" if c["ok"] else c["error"]) for c in ctl_tcp))
p("Control HTTPS (direct, %s): %s" % (CONTROL_URL, why(ctl_http)))
E["control"] = {"tcp": ctl_tcp, "https_direct": ctl_http}
net_ok = any(c["ok"] for c in ctl_tcp) or ctl_http["ok"]

# ===================================================================
hdr("1. DNS (plain UDP/TCP, device resolver, DNS-over-HTTPS)")
def dig_q(server, rtype, use_tcp):
    cmd = ["dig"] + ([f"@{server}"] if server else []) + [HOST, rtype, "+time=4", "+tries=1", "+noall", "+comments", "+answer"]
    if use_tcp: cmd.append("+tcp")
    rc, o, e = sh(cmd, 20)
    m = re.search(r"status:\s*(\w+)", o)
    status = m.group(1) if m else ("DIG_MISSING" if rc == 127 else "NO_RESPONSE")
    ips = [l.split()[4] for l in o.splitlines() if l and l[0] != ";" and len(l.split()) >= 5 and l.split()[3] == rtype]
    return {"via": "tcp53" if use_tcp else "udp53", "server": server or "resolv.conf", "type": rtype, "status": status, "ips": ips}

def doh_q(name, dom, ip, tmpl, rtype):
    rc, o, e = sh(["curl", "-sS", "--noproxy", "*", "--max-time", "10", "--resolve", f"{dom}:443:{ip}",
                   "-H", "accept: application/dns-json", tmpl.format(h=HOST, t=rtype)], 15)
    try:
        j = json.loads(o)
        status = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"}.get(j.get("Status"), str(j.get("Status")))
        want = 1 if rtype == "A" else 28
        ips = [a["data"] for a in j.get("Answer", []) if a.get("type") == want]
    except Exception:
        status, ips = "NO_RESPONSE", []
    return {"via": "doh", "server": name, "type": rtype, "status": status, "ips": ips}

def sys_q():
    out = []
    for rtype, fam in (("A", socket.AF_INET), ("AAAA", socket.AF_INET6)):
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(HOST, None, fam, socket.SOCK_STREAM)})
            out.append({"via": "getaddrinfo", "server": "system", "type": rtype, "status": "NOERROR" if ips else "NODATA", "ips": ips})
        except socket.gaierror as e:
            out.append({"via": "getaddrinfo", "server": "system", "type": rtype, "status": "NODATA/NXDOMAIN (%s)" % e.errno, "ips": []})
    return out

dns_plain, dns_doh = [], []
if HOST_IS_IP:
    p("Destination is an IP literal; DNS layer skipped.")
    all_ips = [HOST]; ip_src = {HOST: {"literal"}}
else:
    with cf.ThreadPoolExecutor(MAXP) as ex:
        fs = [ex.submit(dig_q, s, t, tc) for s in RESOLVERS for t in ("A", "AAAA") for tc in (False, True)]
        fd = [ex.submit(doh_q, *d, t) for d in DOH for t in ("A", "AAAA")]
        dns_plain = [f.result() for f in fs] + sys_q()
        dns_doh = [f.result() for f in fd]
    for r in dns_plain + dns_doh:
        p("%-12s %-12s %-5s %-14s %s" % (r["via"], r["server"], r["type"], r["status"], ",".join(r["ips"])))
    ip_src = {}
    for r in dns_doh + dns_plain:
        for ip in r["ips"]: ip_src.setdefault(ip, set()).add("%s/%s" % (r["via"], r["server"]))
    sink = {ip: ip_src.pop(ip) for ip in list(ip_src) if is_sink(ip)}
    all_ips = list(ip_src)
    # zone apex info
    labels = HOST.split("."); zone = None
    for i in range(len(labels) - 1):
        z = ".".join(labels[i:])
        if sh(["dig", "@8.8.8.8", z, "SOA", "+short", "+time=4", "+tries=1"], 10)[1].strip(): zone = z; break
    if zone:
        ns = sh(["dig", "@8.8.8.8", zone, "NS", "+short", "+time=4", "+tries=1"], 10)[1].split()
        p("Zone: %s  NS: %s" % (zone, ", ".join(ns)))
        E["zone"] = {"name": zone, "ns": ns}
E["dns"] = {"plain": dns_plain, "doh": dns_doh, "ips": {k: sorted(v) for k, v in ip_src.items()}}

if not HOST_IS_IP:
    doh_ok = [r for r in dns_doh if r["status"] in ("NOERROR", "NXDOMAIN")]
    doh_ips = {ip for r in dns_doh for ip in r["ips"]}
    plain_ips = {ip for r in dns_plain for ip in r["ips"] if not is_sink(ip)}
    if any(r["status"] == "DIG_MISSING" for r in dns_plain):
        find("DNS", "WARN", "DIG_MISSING", "dig is not installed (pkg install dnsutils); plain-DNS results are incomplete.")
    if any(r["status"] == "NXDOMAIN" for r in dns_doh) and not doh_ips:
        find("DNS", "PROBLEM", "DNS_NXDOMAIN_CONFIRMED", "DoH (independent of your network's DNS) also says the name does not exist: genuine NXDOMAIN, not interference. Check spelling/registration. [confidence HIGH]")
    elif not doh_ips and not plain_ips:
        find("DNS", "PROBLEM", "DNS_NO_ANSWERS", "No resolution by any method (plain UDP, TCP, device resolver, DoH). Name has no address or all DNS paths are blocked. [confidence MEDIUM]")
    elif doh_ips and not plain_ips:
        find("DNS", "PROBLEM", "DNS_FILTERED", "DoH returns addresses but every plain/system resolver returns none: your network's DNS path is filtering this name. [confidence HIGH]")
    elif doh_ips and plain_ips and not (doh_ips & plain_ips):
        find("DNS", "WARN", "DNS_ANSWER_MISMATCH", "Plain DNS and DoH return disjoint addresses. CDN geo-steering OR poisoning; TCP/TLS sections below decide which. Plain-only: %s" % sorted(plain_ips - doh_ips))
    bad = sorted({"%s/%s" % (r["via"], r["server"]) for r in dns_plain if r["status"] not in ("NOERROR",) and r["type"] == "A"} - {"udp53/resolv.conf"})
    good = {"%s/%s" % (r["via"], r["server"]) for r in dns_plain if r["ips"] and r["type"] == "A"}
    if good and bad and any(b not in good for b in bad):
        find("DNS", "WARN", "DNS_RESOLVER_INCONSISTENT", "Some resolvers answer A and others fail: %s" % [b for b in bad if b not in good])
    for s in RESOLVERS:
        u_ = [r for r in dns_plain if r["server"] == (s or "resolv.conf") and r["via"] == "udp53" and r["type"] == "A"]
        t_ = [r for r in dns_plain if r["server"] == (s or "resolv.conf") and r["via"] == "tcp53" and r["type"] == "A"]
        if u_ and t_ and u_[0]["status"] == "NO_RESPONSE" and t_[0]["status"] == "NOERROR":
            find("DNS", "WARN", "DNS_UDP53_BLOCKED", "Resolver %s answers over TCP but not UDP/53." % (s or "resolv.conf"))
    if sink:
        find("DNS", "PROBLEM", "DNS_SINKHOLED_BY_DEVICE", "Sources %s return a null/loopback address (%s) for this name while %s return real addresses. Something in THIS device's own resolution path (Private DNS, VPN/DNS filter, blocklist profile) blocks the name for apps, whatever the server does. [confidence HIGH]" % (sorted({x for v in sink.values() for x in v}), ",".join(sink), "other sources" if all_ips else "NO source"))
    if not any(f[1] == "DNS" for f in F):
        find("DNS", "OK", "DNS_OK", "Name resolves consistently (%d address(es))." % len(all_ips))

# ===================================================================
hdr("2. TCP CONNECT to every address seen (any source)")
v4 = [i for i in all_ips if ":" not in i][:8]; v6 = [i for i in all_ips if ":" in i][:8]
tcp_res = {}
with cf.ThreadPoolExecutor(MAXP) as ex:
    for ip, r in zip(v4 + v6, ex.map(lambda i: tcp(i, PORT), v4 + v6)):
        tcp_res[ip] = r
        p("%-40s %-4s %s  (from %s)" % (ip, PORT, "OK %sms" % r["ms"] if r["ok"] else r["error"], ",".join(sorted(ip_src.get(ip, [])))))
E["tcp"] = tcp_res
ok4 = [i for i in v4 if tcp_res[i]["ok"]]; ok6 = [i for i in v6 if tcp_res[i]["ok"]]
if v6 and not ok6 and ok4 and all(tcp_res[i]["error"] in ("ENETUNREACH", "EHOSTUNREACH", "EADDRNOTAVAIL") for i in v6):
    find("TCP", "INFO", "NO_IPV6_ROUTE", "Device has no IPv6 route; IPv6 failures are local, not a destination fault.")
if v4 and not ok4 and net_ok:
    errs = sorted({tcp_res[i]["error"] for i in v4})
    meaning = {"TIMEOUT": "packets silently dropped (firewall/blackhole/host down)", "ECONNREFUSED": "host or middlebox actively refused (RST)",
               "ECONNRESET": "connection reset right after SYN-ACK/connect"}
    find("TCP", "PROBLEM", "IP_UNREACHABLE", "Control hosts are reachable, but every IPv4 address of the destination fails TCP/%s: %s. Sources of those IPs: %s. [confidence HIGH that the path to these IPs is blocked/down; server vs. middlebox not separable from here]" % (PORT, "; ".join("%s=%s" % (e, meaning.get(e, e)) for e in errs), sorted({s for i in v4 for s in ip_src[i]})))
elif v4 and ok4 and len(ok4) < len(v4):
    find("TCP", "WARN", "TCP_PARTIAL", "Reachable: %s ; failing: %s" % (ok4, [i for i in v4 if i not in ok4]))
elif ok4 or ok6:
    find("TCP", "OK", "TCP_OK", "TCP/%s connects to %s" % (PORT, ok4 + ok6))

# ===================================================================
if (v4 or v6) and not (ok4 or ok6):
    p80 = {ip: tcp(ip, 80) for ip in (v4 + v6)[:4]}
    for ip, r in p80.items(): p("port 80 probe %-30s %s" % (ip, "OK" if r["ok"] else r["error"]))
    E["tcp_port80"] = p80
    up80 = [i for i, r in p80.items() if r["ok"]]
    if up80:
        plain = "http://%s%s" % (u.netloc.split(":")[0], u.path or "/") + ("?" + u.query if u.query else "")
        r80 = curl(["--noproxy", "*", "--resolve", "%s:80:%s" % (HOST, bracket(up80[0])), plain])
        E["http_port80"] = r80
        p("plain HTTP via %s: %s" % (up80[0], why(r80)))
        find("TCP", "PROBLEM", "PORT443_FILTERED_HOST_UP", "Host %s is up and answers TCP/80 (plain HTTP: %s) but silently drops TCP/443 from this network. Only 443 is affected: firewall on the server side or a filter on the path to port 443. Not DNS, not SNI (the SYN never completes). [confidence HIGH; server vs path needs a second network]" % (up80[0], why(r80)))
    find("TCP", "INFO", "PORT80_PROBE", "Port 80: %s. (443 and 80 both silent = host-level drop; 80 answers = 443-specific filtering.)" % {i: ("OK" if r["ok"] else r["error"]) for i, r in p80.items()})
hdr("3. TLS (SNI matrix: real SNI / no SNI / control SNI / fully verified)")
def cert_info(der):
    pem = ssl.DER_cert_to_PEM_cert(der)
    rc, o, e = sh(["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate"], 10, inp=pem)
    d = {"sha256": hashlib.sha256(der).hexdigest()}
    for l in o.splitlines():
        if "=" in l: k, v = l.split("=", 1); d[k.strip()] = v.strip()
    return d

def tls_probe(ip, sni, verify, timeout=10):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.check_hostname = True; ctx.verify_mode = ssl.CERT_REQUIRED
        cf_ = [os.environ.get("SSL_CERT_FILE"), os.path.join(os.environ.get("PREFIX", "/data/data/com.termux/files/usr"), "etc/tls/cert.pem")]
        for f in cf_:
            if f and os.path.exists(f): ctx.load_verify_locations(f); break
        else: ctx.load_default_certs()
    else:
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM); s.settimeout(timeout); t = time.time()
    try:
        s.connect((ip, PORT))
        ss = ctx.wrap_socket(s, server_hostname=sni)
        r = {"ok": True, "version": ss.version(), "cipher": ss.cipher()[0], "cert": cert_info(ss.getpeercert(True)), "ms": round((time.time() - t) * 1000)}
        ss.close(); return r
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "error": "CERT_VERIFY_FAILED", "detail": getattr(e, "verify_message", str(e))}
    except ssl.SSLError as e:
        m = str(e); k = "RESET" if "reset" in m.lower() else "EOF" if "EOF" in m else "TLS_ALERT_OR_ERROR"
        return {"ok": False, "error": k, "detail": m[:160]}
    except socket.timeout:
        return {"ok": False, "error": "TIMEOUT"}
    except ConnectionResetError:
        return {"ok": False, "error": "RESET"}
    except OSError as e:
        return {"ok": False, "error": errno.errorcode.get(e.errno, str(e))}
    finally:
        s.close()

tls_res = {}
reach = ok4 + ok6
if reach and not HOST_IS_IP:
    variants = [("sni_host", HOST, False), ("no_sni", None, False), ("sni_control", CONTROL_SNI, False), ("verified", HOST, True)]
    with cf.ThreadPoolExecutor(MAXP) as ex:
        jobs = {(ip, n): ex.submit(tls_probe, ip, sni, ver) for ip in reach for n, sni, ver in variants}
        for ip in reach:
            tls_res[ip] = {n: jobs[(ip, n)].result() for n, _, _ in variants}
    for ip, m in tls_res.items():
        p("-- %s" % ip)
        for n, r in m.items():
            p("   %-12s %s" % (n, ("OK %s %s sha256=%s.. issuer=%s" % (r["version"], r["cipher"], r["cert"]["sha256"][:16], r["cert"].get("issuer", "?")[:60])) if r["ok"] else "%s %s" % (r["error"], r.get("detail", ""))))
    ok = lambda r: bool(r and r["ok"])
    soft = ("RESET", "TIMEOUT", "EOF", "ECONNRESET")
    for ip, m in tls_res.items():
        if not ok(m["sni_host"]) and (ok(m["no_sni"]) or ok(m["sni_control"])):
            if m["sni_host"]["error"] in soft:
                find("TLS", "PROBLEM", "SNI_BLOCKING", "%s: handshake dies (%s) ONLY when SNI is '%s'; same IP completes TLS with other/no SNI. Name-based filtering in the path. [confidence HIGH]" % (ip, m["sni_host"]["error"], HOST))
            else:
                find("TLS", "WARN", "SERVER_REJECTS_SNI", "%s: server rejects SNI '%s' (%s) but accepts others: virtual-host not configured there." % (ip, HOST, m["sni_host"]["error"]))
        elif not any(ok(m[n]) for n in ("sni_host", "no_sni", "sni_control")):
            find("TLS", "PROBLEM", "TLS_FAILS_ALL_VARIANTS", "%s: TCP connects but no TLS variant completes (%s). Not TLS on that port, or a middlebox kills TLS regardless of SNI. [confidence MEDIUM]" % (ip, sorted({m[n]["error"] for n in m})))
        elif ok(m["sni_host"]) and not ok(m["verified"]):
            c = m["sni_host"]["cert"]
            find("TLS", "PROBLEM", "CERT_INVALID", "%s: handshake works but certificate is not trusted/valid for %s (%s). Presented issuer: %s, subject: %s. Interception or misconfigured server. [confidence HIGH on the failure, cause needs the issuer above]" % (ip, HOST, m["verified"].get("detail"), c.get("issuer"), c.get("subject")))
    fps = {m["sni_host"]["cert"]["sha256"] for m in tls_res.values() if m["sni_host"]["ok"]}
    if len(fps) > 1: find("TLS", "WARN", "CERT_DIFFERS_ACROSS_IPS", "%d distinct certificates across IPs (normal for CDNs; suspicious otherwise)." % len(fps))
    if not any(f[1] == "TLS" and f[2] in ("PROBLEM", "WARN") for f in F):
        find("TLS", "OK", "TLS_OK", "TLS completes with a valid, trusted certificate.")
else:
    p("No TCP-reachable address; TLS probes skipped.")
E["tls"] = tls_res

# ===================================================================
hdr("4. HTTP(S) DIRECT (system DNS, then pinned to each IP, bypassing all proxies)")
http_res = {}
sysd = {"v4": curl(["--noproxy", "*", "-4", TARGET]), "v6": curl(["--noproxy", "*", "-6", TARGET])}
for k, r in sysd.items(): p("system DNS %s: %s  remote=%s tls=%sms total=%sms %s" % (k, why(r), r["remote"], r["tls_ms"], r["total_ms"], r["err"] if not r["ok"] else ""))
http_res["system"] = sysd
pinned = {}
with cf.ThreadPoolExecutor(MAXP) as ex:
    ips = ok4 + ok6
    for ip, r in zip(ips, ex.map(lambda i: curl(["--noproxy", "*", "--resolve", "%s:%s:%s" % (HOST, PORT, bracket(i)), TARGET]), ips)):
        pinned[ip] = r; p("pinned %-40s %s" % (ip, why(r)))
http_res["pinned"] = pinned
E["http"] = http_res
direct_ok = any(r["ok"] for r in list(pinned.values()) + [sysd["v4"], sysd["v6"]])
direct_reached = any(r["reached"] for r in list(pinned.values()) + [sysd["v4"], sysd["v6"]])
if direct_ok:
    find("HTTP", "OK", "DIRECT_OK", "Direct HTTPS request succeeds.")
elif direct_reached:
    codes = sorted({r["http"] for r in list(pinned.values()) + list(sysd.values()) if r["reached"]})
    find("HTTP", "WARN", "HTTP_STATUS_ERROR", "Network path works end to end; server answered HTTP %s. This is application-level (auth, UA, geo, WAF), not connectivity." % codes)
elif reach:
    errs = sorted({why(r) for r in pinned.values()})
    find("HTTP", "PROBLEM", "HTTP_FAILS_AFTER_TCP", "TCP connects but HTTPS request fails everywhere: %s" % errs)

# ===================================================================
hdr("5. PAC")
pac = {"source": PAC_SRC}
PACF = os.path.join(RUN, "proxy.pac")
routes_t, routes_c = [], []
if PAC_SRC:
    if os.path.exists(PAC_SRC): shutil.copy(PAC_SRC, PACF); pac["fetch"] = {"ok": True, "local_file": True}
    else:
        r = curl(["--noproxy", "*", "-L", "-D", os.path.join(RUN, "pac.headers"), PAC_SRC])
        rc, o, e = sh(["curl", "-fLsS", "--noproxy", "*", "--connect-timeout", "10", "--max-time", "30", "-o", PACF, PAC_SRC], 40)
        pac["fetch"] = {"ok": rc == 0 and os.path.exists(PACF), "http": r["http"], "exit": rc, "err": e.strip()[:200]}
    if pac["fetch"]["ok"] and os.path.getsize(PACF) > 0:
        body = open(PACF, errors="replace").read()
        pac["sha256"] = hashlib.sha256(body.encode()).hexdigest(); pac["bytes"] = len(body)
        p("PAC fetched: %d bytes sha256=%s" % (len(body), pac["sha256"][:16]))
        if "FindProxyForURL" not in body:
            find("PAC", "PROBLEM", "PAC_INVALID", "Downloaded file has no FindProxyForURL (starts: %r). Captive portal/login page/error page instead of a PAC? [confidence HIGH]" % body[:80])
        else:
            outj = os.path.join(RUN, "pac-result.json")
            sh(["node", os.path.join(RUN, "pac_eval.js"), PACF, json.dumps([TARGET, CONTROL_URL]), outj], 60)
            try: pr = json.load(open(outj))
            except Exception: pr = {"ok": False, "error": "evaluator produced no output"}
            pac["eval"] = pr
            if pr.get("ok"):
                routes_t = pr["results"][TARGET]["routes"]; routes_c = pr["results"][CONTROL_URL]["routes"]
                p("PAC result for target : %s" % pr["results"][TARGET]["raw"])
                p("PAC result for control: %s" % pr["results"][CONTROL_URL]["raw"])
                p("(PAC dnsResolve()/myIpAddress() ran on THIS device, so host-dependent rules reflect this device only.)")
            else:
                find("PAC", "WARN", "PAC_EVAL_FAILED", "Could not evaluate PAC here (%s). Raw PAC saved at %s; route choice is UNKNOWN, not assumed." % (pr.get("error"), PACF))
    else:
        find("PAC", "PROBLEM", "PAC_FETCH_FAILED", "PAC could not be downloaded: %s [confidence HIGH]" % pac["fetch"])
else:
    p("No PAC supplied.")

def proxy_url(route):
    d, ep = route["directive"], route["endpoint"]
    return {"PROXY": "http://", "HTTP": "http://", "HTTPS": "https://", "SOCKS": "socks4a://", "SOCKS4": "socks4a://", "SOCKS5": "socks5h://"}.get(d, None), ep

def test_route(route):
    scheme, ep = proxy_url(route)
    if scheme is None: return {"route": route, "status": "DIRECT" if route["directive"] == "DIRECT" else "UNSUPPORTED"}
    host, _, port = ep.rpartition(":")
    host = host.strip("[]")
    try: pt = int(port)
    except ValueError: return {"route": route, "status": "BAD_ENDPOINT"}
    t = tcp(host, pt) if host else {"ok": False, "error": "NO_HOST"}
    r = {"route": route, "proxy_tcp": t}
    if t["ok"]:
        r["target"] = curl(["--proxy", scheme + ep, TARGET]); r["control"] = curl(["--proxy", scheme + ep, CONTROL_URL])
    return r

route_res = []
if routes_t:
    uniq = {(r["directive"], r["endpoint"]): r for r in routes_t}.values()
    with cf.ThreadPoolExecutor(MAXP) as ex: route_res = list(ex.map(test_route, uniq))
    for r in route_res:
        rt = "%s %s" % (r["route"]["directive"], r["route"]["endpoint"])
        if r.get("status"): p("%-30s %s" % (rt, r["status"]))
        elif not r["proxy_tcp"]["ok"]: p("%-30s proxy TCP %s" % (rt, r["proxy_tcp"]["error"]))
        else: p("%-30s target: %s | control: %s" % (rt, why(r["target"]), why(r["control"])))
    first = routes_t[0]
    for r in route_res:
        rt = "%s %s" % (r["route"]["directive"], r["route"]["endpoint"])
        if r.get("status") == "DIRECT":
            if not direct_ok and net_ok and not direct_reached:
                find("PAC", "PROBLEM", "PAC_DIRECT_BUT_PATH_FAILS", "PAC sends this URL DIRECT, and the direct path fails (see TCP/TLS/HTTP above): PAC is not the cause.")
            continue
        if r.get("status"): continue
        if not r["proxy_tcp"]["ok"]:
            find("PAC", "PROBLEM", "PROXY_UNREACHABLE", "%s: cannot even open TCP to the proxy (%s). [confidence HIGH]" % (rt, r["proxy_tcp"]["error"]))
        elif r["target"]["ok"]:
            find("PAC", "OK", "PROXY_OK", "%s: reaches the target (HTTP %s)." % (rt, r["target"]["http"]))
        elif r["control"]["ok"]:
            find("PAC", "PROBLEM", "PROXY_DEST_SPECIFIC_FAILURE", "%s: proxy works for %s but NOT for the target (%s). The proxy or something beyond it blocks/can't reach this destination. [confidence HIGH]" % (rt, CONTROL_URL, why(r["target"])))
        else:
            find("PAC", "PROBLEM", "PROXY_BROKEN", "%s: proxy accepts TCP but fails both target (%s) and control (%s) - proxy-side fault or auth required (407). [confidence MEDIUM]" % (rt, why(r["target"]), why(r["control"])))
    first_r = [r for r in route_res if (r["route"]["directive"], r["route"]["endpoint"]) == (first["directive"], first["endpoint"])]
    first_works = bool(first_r and (first_r[0].get("status") == "DIRECT" and direct_ok or first_r[0].get("target", {}).get("ok")))
    any_pac_works = any(r.get("target", {}).get("ok") for r in route_res)
    if direct_ok and not first_works and first["directive"] != "DIRECT":
        find("PAC", "PROBLEM", "PAC_BREAKS_ACCESS", "Direct path works, but the PAC's FIRST choice (%s %s) fails: a client obeying the PAC is sent into a dead/filtering route. [confidence HIGH]" % (first["directive"], first["endpoint"]))
    if not direct_ok and any_pac_works:
        find("PAC", "INFO", "ONLY_VIA_PAC", "Target is reachable only through a PAC route, not directly.")
    if not net_ok and any(r.get("control", {}).get("ok") for r in route_res):
        find("LOCAL", "INFO", "PROXY_REQUIRED_NETWORK", "No direct internet from this device, but PAC proxies work: direct failures above are expected on this network.")
elif PAC_SRC and not any(f[1] == "PAC" for f in F):
    find("PAC", "WARN", "PAC_NO_ROUTES", "PAC evaluated but returned no routes.")
E["pac"] = {"info": pac, "routes": route_res}

if not net_ok and not any(f[3] == "PROXY_REQUIRED_NETWORK" for f in F):
    find("LOCAL", "PROBLEM", "NO_CONNECTIVITY", "Control hosts unreachable directly (TCP and HTTPS) and no working PAC proxy: the device has no usable path out. [confidence HIGH]")

# ===================================================================
hdr("6. ROUTE (non-root traceroute/tracepath; informational only)")
trace = {}
for fam, lst in (("ipv4", ok4), ("ipv6", ok6)):
    if not lst: continue
    cmd = ["traceroute", "-n", "-m", "20", "-w", "2", "-q", "1"] + (["-6"] if fam == "ipv6" else []) + [lst[0]]
    rc, o, e = sh(cmd, 70)
    if rc in (127,) or "not permitted" in (o + e).lower() or not o.strip():
        rc, o, e = sh(["tracepath", "-n"] + (["-6"] if fam == "ipv6" else []) + [lst[0]], 70)
    trace[fam] = (o + e).strip(); p("-- %s -> %s\n%s" % (fam, lst[0], trace[fam][:1500]))
E["trace"] = trace

# ===================================================================
hdr("VERDICT")
order = {"PROBLEM": 0, "WARN": 1, "INFO": 2, "OK": 3}
for _, layer, level, code, text in sorted(F, key=lambda f: (f[0], order[f[2]])):
    p("[%-7s][%-5s] %s: %s" % (level, layer, code, text))
problems = sorted([f for f in F if f[2] == "PROBLEM"], key=lambda f: f[0])
p()
if problems:
    f = problems[0]
    p("PRIMARY DIAGNOSIS (earliest failing layer): %s - %s" % (f[3], f[4]))
    if len(problems) > 1: p("Further problems also found: %s" % ", ".join(x[3] for x in problems[1:]))
else:
    warns = [f for f in F if f[2] == "WARN"]
    p("NO NETWORK-PATH FAULT FOUND from this device." + (" Notes: %s." % ", ".join(w[3] for w in warns) if warns else ""))
    p("If the real client still fails, the cause is above what packets show here: app-level auth, headers/UA, client certificates, system clock, or a different network than this device.")
p("\nWhat this cannot prove without gateway-side or other-vantage evidence:")
for l in ("Who exactly is dropping packets (carrier vs router vs server) - only that the path fails and which layer.",
          "DPI by SNI is shown only where the same IP behaves differently per SNI; it is not shown by timeouts alone.",
          "Traceroute silence is not a broken route; non-root tracing is UDP/ICMP only.",
          "Results are from THIS device and network at THIS moment; repeat on a second network to separate local from global."):
    p(" - " + l)
E["findings"] = [{"layer": f[1], "level": f[2], "code": f[3], "text": f[4]} for f in F]
save("evidence.json", E)
PY

python "$RUN/diag.py" "$RUN" "$TARGET" "$PAC_SRC"

echo
echo "Full report : $RUN/report.txt"
echo "Evidence    : $RUN/evidence.json"
echo "PAC file    : $RUN/proxy.pac"
# close our output so tee sees EOF, then wait until it has flushed everything
exec >&- 2>&-
wait "$TEE_PID" 2>/dev/null
