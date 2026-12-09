 #!/bin/zsh
# netdiag-macos.zsh - layered, no-root diagnosis of one HTTPS destination (macOS).
# Uses only what ships with macOS: dig, nc, openssl (LibreSSL), curl, dscacheutil, shasum, perl.
# PAC: fetched and checked; PROXY endpoints are tested, NOT evaluated.
# Usage: ./netdiag-macos.zsh https://host/path [pac-url]
TARGET=$1
PAC=${2:-}
[[ $TARGET == https://* ]] || { print "Usage: $0 https://host/path [pac-url]"; exit 1 }
HOST=${${TARGET#https://}%%[/:]*}
PORT=443
CONTROL=example.com
RESOLVERS=(8.8.8.8 9.9.9.11 1.0.0.2)
RUN=$HOME/network-forensics/$(date +%Y%m%d-%H%M%S)
mkdir -p "$RUN"
LOG=$RUN/report.txt

say() { print -r -- "$*" | tee -a "$LOG" }
FIND=()
finding() { FIND+=("$1|$2|$3|$4"); say "[$2][$1] $3: $4" }
tmo() { perl -e 'alarm 12; exec @ARGV' "$@" }

# ---------- LOCAL ----------
say "== LOCAL =="
NET_OK=0
for ip in 1.1.1.1 8.8.8.8 9.9.9.9; do
  if nc -z -G 6 $ip 443 >/dev/null 2>&1; then say "control $ip:443 OK"; NET_OK=1; else say "control $ip:443 FAIL"; fi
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
       if [[ $src == udp/* ]]; then (( PLAIN_N++ )); elif [[ $src == doh/* ]]; then (( DOH_N++ )); fi ;;
  esac
}
for srv in $RESOLVERS; do
  for t in A AAAA; do
    out=$(dig @$srv $HOST $t +short +time=4 +tries=1 2>/dev/null | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:')
    say "udp $srv $t: ${out:-none}"
    for ip in ${(f)out}; do [[ -n $ip ]] && add $ip udp/$srv; done
  done
done
sys=$(dscacheutil -q host -a name $HOST 2>/dev/null | awk '/ip_address/{print $2}')
say "system (dscacheutil): ${sys:-none}"
for ip in ${(f)sys}; do [[ -n $ip ]] && add $ip system; done
for d in cloudflare-dns.com/dns-query dns.google/resolve; do
  name=${d%%/*}
  for t in A AAAA; do
    j=$(curl -sS --max-time 10 --noproxy '*' -H 'accept: application/dns-json' "https://$d?name=$HOST&type=$t" 2>&1)
    ans=$(print -r -- "$j" | grep -o '"data":"[^"]*"' | cut -d'"' -f4 | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:')
    say "doh $name $t: ${ans:-none}"
    for ip in ${(f)ans}; do [[ -n $ip ]] && add $ip doh/$name; done
  done
done
UNIQ=(${(u)IPS})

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
for ip in ${UNIQ[1,8]}; do
  if nc -z -G 8 $ip $PORT >/dev/null 2>&1; then say "$ip OK"; REACH+=($ip); else say "$ip FAIL"; fi
done
if (( ${#UNIQ[@]} && ${#REACH[@]} == 0 )); then
  up80=
  for ip in ${UNIQ[1,4]}; do
    if nc -z -G 8 $ip 80 >/dev/null 2>&1; then up80=$ip; break; fi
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
  out=$(perl -e 'alarm 12; exec @ARGV' openssl s_client -connect "$1:443" -servername "$2" -showcerts </dev/null 2>/dev/null)
  [[ $out == *"BEGIN CERTIFICATE"* ]] && print -r -- OK || print -r -- FAIL
}
if (( ${#REACH[@]} )); then
  ip=${REACH[1]}
  a=$(tls_ok $ip $HOST); b=$(tls_ok $ip $CONTROL)
  if err=$(curl -sS -o /dev/null --max-time 15 --resolve "$HOST:$PORT:$ip" "$TARGET" 2>&1); then c=OK; else c="FAIL ${err[1,160]}"; fi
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
for ip in $REACH; do
  r=$(curl -sS -o /dev/null --max-time 15 --noproxy '*' --resolve "$HOST:$PORT:$ip" -w '%{http_code} remote=%{remote_ip}' "$TARGET" 2>&1)
  say "pinned $ip: ${r[1,160]}"
  case $r in 2*|3*) HTTP_OK=1 ;; 4*|5*) HTTP_REACHED=1 ;; esac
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
    say "PAC: $(wc -c < "$RUN/proxy.pac") bytes sha256=$(shasum -a 256 "$RUN/proxy.pac" | cut -c1-16)"
    if grep -q FindProxyForURL "$RUN/proxy.pac"; then
      say "PROXY endpoints listed in PAC (NOT evaluated here):"
      for ep in ${(f)"$(grep -oE 'PROXY [0-9.]+:[0-9]+' "$RUN/proxy.pac" | awk '{print $2}' | sort -u)"}; do
        r=$(curl -sS -o /dev/null --max-time 15 -x "http://$ep" -w '%{http_code}' "$TARGET" 2>&1)
        say "  $ep -> target: ${r[1,120]}"
      done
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
primary=
for f in $FIND; do
  parts=("${(@s:|:)f}")
  if [[ ${parts[2]} == PROBLEM && -z $primary ]]; then primary="${parts[3]} - ${parts[4]}"; fi
done
if [[ -n $primary ]]; then say "PRIMARY (earliest failing layer): $primary"
else say "No network-path fault found from this machine."; fi
say "Cannot prove from here: which party drops packets. Re-run from a second network to place the block."
say "Output: $RUN"
