 #!/usr/bin/env bash
# netdiag-debian.sh - layered, no-root diagnosis of one HTTPS destination (Debian/Ubuntu).
# Needs: sudo apt install dnsutils netcat-openbsd openssl curl
# PAC: fetched and checked; PROXY endpoints are tested, NOT evaluated.
# IPv4 only for the TCP and TLS checks.
# Usage: ./netdiag-debian.sh https://host/path [pac-url]
set -uo pipefail

TARGET="${1:?usage: $0 https://host/path [pac-url]}"
PAC="${2:-}"
HOST="${TARGET#https://}"; HOST="${HOST%%[/:]*}"
PORT=443
CONTROL=example.com
RESOLVERS=(8.8.8.8 9.9.9.11 1.0.0.2)
RUN="$HOME/network-forensics/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN"; LOG="$RUN/report.txt"

say() { printf '%s\n' "$*" | tee -a "$LOG"; }
FIND=()
finding() { FIND+=("$1|$2|$3|$4"); say "[$2][$1] $3: $4"; }
tcp_ok() { timeout 8 bash -c "exec 3<>/dev/tcp/$1/$2" >/dev/null 2>&1; }

for c in dig openssl curl; do
  command -v "$c" >/dev/null || say "missing $c: sudo apt install dnsutils openssl curl"
done

# ---------- LOCAL ----------
say "== LOCAL =="
NET_OK=0
for ip in 1.1.1.1 8.8.8.8 9.9.9.9; do
  if tcp_ok "$ip" 443; then say "control $ip:443 OK"; NET_OK=1; else say "control $ip:443 FAIL"; fi
done
(( NET_OK )) || finding LOCAL WARN NO_DIRECT_INTERNET "no control host reachable directly; only a PAC path can work"

# ---------- DNS ----------
say "== DNS =="
IPS=(); SINKS=(); PLAIN_N=0; DOH_N=0
add() {
  local ip=$1 src=$2
  case $ip in
    0.0.0.0|::|::1|127.*) SINKS+=("$ip/$src") ;;
    *) IPS+=("$ip")
       case $src in
         udp/*) PLAIN_N=$((PLAIN_N+1)) ;;
         doh/*) DOH_N=$((DOH_N+1)) ;;
       esac ;;
  esac
}
for srv in "${RESOLVERS[@]}"; do
  for t in A AAAA; do
    out=$(dig @"$srv" "$HOST" "$t" +short +time=4 +tries=1 2>/dev/null | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:')
    say "udp $srv $t: ${out:-none}"
    while IFS= read -r ip; do [[ -n $ip ]] && add "$ip" "udp/$srv"; done <<< "$out"
  done
done
sys=$(getent ahosts "$HOST" | awk '{print $1}' | sort -u)
say "system (getent): ${sys:-none}"
while IFS= read -r ip; do [[ -n $ip ]] && add "$ip" system; done <<< "$sys"
for d in cloudflare-dns.com/dns-query dns.google/resolve; do
  name=${d%%/*}
  for t in A AAAA; do
    j=$(curl -sS --max-time 10 --noproxy '*' -H 'accept: application/dns-json' "https://$d?name=$HOST&type=$t" 2>&1)
    ans=$(printf '%s' "$j" | grep -o '"data":"[^"]*"' | cut -d'"' -f4 | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:')
    say "doh $name $t: ${ans:-none}"
    while IFS= read -r ip; do [[ -n $ip ]] && add "$ip" "doh/$name"; done <<< "$ans"
  done
done
UNIQ=()
while IFS= read -r ip; do [[ -n $ip ]] && UNIQ+=("$ip"); done < <(printf '%s\n' "${IPS[@]+"${IPS[@]}"}" | sort -u)

if (( ${#SINKS[@]} && ${#UNIQ[@]} )); then
  finding DNS PROBLEM DNS_SINKHOLED_BY_DEVICE "sinks ${SINKS[*]} while others return real addresses: this machine's own resolution (Private DNS, VPN or DNS filter, blocklist) blocks the name [confidence HIGH]"
elif (( ${#UNIQ[@]} == 0 )); then
  finding DNS PROBLEM DNS_NO_ANSWERS "no source returned an address [confidence MEDIUM]"
elif (( PLAIN_N == 0 && DOH_N > 0 )); then
  finding DNS PROBLEM DNS_FILTERED "DoH answers but no plain resolver does: this network's DNS path filters the name [confidence HIGH]"
else
  finding DNS OK DNS_OK "${#UNIQ[@]} address(es) resolved"
fi

# ---------- TCP ----------
say "== TCP $PORT =="
REACH=()
for ip in "${UNIQ[@]:0:8}"; do
  if [[ $ip == *:* ]]; then say "$ip skipped (IPv6 not tested by this version)"; continue; fi
  if tcp_ok "$ip" "$PORT"; then say "$ip OK"; REACH+=("$ip"); else say "$ip FAIL"; fi
done
if (( ${#UNIQ[@]} && ${#REACH[@]} == 0 )); then
  up80=""
  for ip in "${UNIQ[@]:0:4}"; do
    [[ $ip == *:* ]] && continue
    if tcp_ok "$ip" 80; then up80=$ip; break; fi
  done
  if [[ -n $up80 ]]; then
    finding TCP PROBLEM PORT443_FILTERED_HOST_UP "$up80 answers TCP/80 but drops TCP/$PORT [confidence HIGH; a second network places the block]"
  elif (( NET_OK )); then
    finding TCP PROBLEM IP_UNREACHABLE "all addresses fail TCP/$PORT while control hosts connect [confidence HIGH]"
  fi
elif (( ${#REACH[@]} )); then
  finding TCP OK TCP_OK "connects to ${REACH[*]}"
fi

# ---------- TLS ----------
say "== TLS =="
tls_ok() {
  local out
  out=$(timeout 12 openssl s_client -connect "$1:443" -servername "$2" -showcerts </dev/null 2>/dev/null)
  if [[ $out == *"BEGIN CERTIFICATE"* ]]; then echo OK; else echo FAIL; fi
}
if (( ${#REACH[@]} )); then
  ip=${REACH[0]}
  a=$(tls_ok "$ip" "$HOST"); b=$(tls_ok "$ip" "$CONTROL")
  if c=$(curl -sS -o /dev/null --max-time 15 --resolve "$HOST:$PORT:$ip" "$TARGET" 2>&1); then c=OK; else c="FAIL ${c:0:160}"; fi
  say "sni_host    : $a"
  say "sni_control : $b"
  say "verified    : $c"
  if [[ $a != OK && $b == OK ]]; then
    finding TLS PROBLEM SNI_BLOCKING "$ip completes TLS with SNI $CONTROL but not $HOST [confidence HIGH]"
  elif [[ $a != OK ]]; then
    finding TLS PROBLEM TLS_FAILS "no SNI variant completes TLS on $ip [confidence MEDIUM]"
  elif [[ $c != OK ]]; then
    finding TLS PROBLEM CERT_INVALID "$c [confidence HIGH]"
  else
    finding TLS OK TLS_OK "handshake completes with a trusted certificate"
  fi
fi

# ---------- HTTP ----------
say "== HTTP =="
HTTP_OK=0; HTTP_REACHED=0
for ip in "${REACH[@]+"${REACH[@]}"}"; do
  r=$(curl -sS -o /dev/null --max-time 15 --noproxy '*' --resolve "$HOST:$PORT:$ip" -w '%{http_code} remote=%{remote_ip}' "$TARGET" 2>&1)
  say "pinned $ip: ${r:0:160}"
  case $r in
    2*|3*) HTTP_OK=1 ;;
    4*|5*) HTTP_REACHED=1 ;;
  esac
done
if (( ${#REACH[@]} )); then
  if (( HTTP_OK )); then finding HTTP OK HTTP_OK "request succeeds"
  elif (( HTTP_REACHED )); then finding HTTP WARN HTTP_STATUS_ERROR "server answered with an error status: application-level"
  else finding HTTP PROBLEM HTTP_FAILS_AFTER_TCP "TCP and TLS may work but HTTPS requests fail"
  fi
fi

# ---------- PAC ----------
say "== PAC =="
if [[ -n $PAC ]]; then
  if curl -fsS --noproxy '*' --max-time 30 -o "$RUN/proxy.pac" "$PAC"; then
    say "PAC: $(wc -c < "$RUN/proxy.pac") bytes sha256=$(sha256sum "$RUN/proxy.pac" | cut -c1-16)"
    if grep -q FindProxyForURL "$RUN/proxy.pac"; then
      say "PROXY endpoints listed in PAC (NOT evaluated here):"
      while IFS= read -r ep; do
        r=$(curl -sS -o /dev/null --max-time 15 -x "http://$ep" -w '%{http_code}' "$TARGET" 2>&1)
        say "  $ep -> target: ${r:0:120}"
      done < <(grep -oE 'PROXY [0-9.]+:[0-9]+' "$RUN/proxy.pac" | awk '{print $2}' | sort -u)
    else
      finding PAC PROBLEM PAC_INVALID "no FindProxyForURL in file (captive portal or error page?) [confidence HIGH]"
    fi
  else
    finding PAC PROBLEM PAC_FETCH_FAILED "could not download $PAC"
  fi
fi

# ---------- VERDICT ----------
say ""
say "== VERDICT =="
primary=""
for f in "${FIND[@]+"${FIND[@]}"}"; do
  IFS='|' read -r _ level code text <<< "$f"
  if [[ $level == PROBLEM && -z $primary ]]; then primary="$code - $text"; fi
done
if [[ -n $primary ]]; then say "PRIMARY (earliest failing layer): $primary"
else say "No network-path fault found from this machine."; fi
say "Cannot prove from here: which party drops packets. Re-run from a second network to place the block."
say "Output: $RUN"
