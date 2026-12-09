# netdiag.ps1 - layered, no-root diagnosis of one HTTPS destination (Windows 10/11).
# Works in Windows PowerShell 5.1 and PowerShell 7+.
# Uses Resolve-DnsName, .NET sockets and SslStream, and curl.exe (built into Windows 10 1803+).
# PAC: fetched and checked; PROXY endpoints are tested, not evaluated (netdiag.py does that).
# Usage: powershell -ExecutionPolicy Bypass -File .\netdiag.ps1 -Target https://host/path [-Pac https://.../proxy.pac]
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$Pac = ""
)

$ErrorActionPreference = "Continue"
$uri = [Uri]$Target
if ($uri.Scheme -ne "https") { throw "Destination must be https://" }
$HostName = $uri.Host
$Port = $uri.Port
$PathQ = $uri.PathAndQuery
$Control = "example.com"
$Resolvers = @("8.8.8.8", "9.9.9.11", "1.0.0.2")

$Run = Join-Path $HOME ("network-forensics\" + (Get-Date -Format "yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Force -Path $Run | Out-Null
$Log = Join-Path $Run "report.txt"
$Findings = New-Object System.Collections.ArrayList

function Say([string]$m = "") { Write-Host $m; Add-Content -Path $Log -Value $m }

function Finding([string]$layer, [string]$level, [string]$code, [string]$text) {
    [void]$Findings.Add([pscustomobject]@{ layer = $layer; level = $level; code = $code; text = $text })
    Say "[$level][$layer] ${code}: $text"
}

function Test-Tcp([string]$ip, [int]$p) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($ip, $p, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(8000)) { return "TIMEOUT" }
        $c.EndConnect($ar)
        return "OK"
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        return ($e.Message -replace '\s+', ' ')
    } finally { $c.Close() }
}

function Test-Tls([string]$ip, [int]$p, [string]$sni, [bool]$verify) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $c.ReceiveTimeout = 10000
        $c.SendTimeout = 10000
        $c.Connect($ip, $p)
        $cb = $null
        if (-not $verify) {
            $cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $cert, $chain, $err) $true }
        }
        $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($sni)
        return "OK $($ssl.SslProtocol)"
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        return ($e.Message -replace '\s+', ' ')
    } finally { $c.Close() }
}

# ---------- LOCAL ----------
Say "== LOCAL =="
$ctl = foreach ($h in "1.1.1.1", "8.8.8.8", "9.9.9.9") { "$h=" + (Test-Tcp $h 443) }
Say ("control TCP 443: " + ($ctl -join ", "))
$netOk = [bool]($ctl | Where-Object { $_ -like "*=OK" })
if (-not $netOk) {
    Finding "LOCAL" "WARN" "NO_DIRECT_INTERNET" "no control host reachable directly; only a PAC path can work"
}

# ---------- DNS ----------
Say "== DNS =="
$script:ipSrc = @{}
$script:sinks = New-Object System.Collections.ArrayList
$script:plainN = 0
$script:dohN = 0

function Add-Ip([string]$ip, [string]$src) {
    if ($ip -in @("0.0.0.0", "::", "::1") -or $ip -like "127.*") {
        [void]$script:sinks.Add("$ip/$src")
        return
    }
    if (-not $script:ipSrc.ContainsKey($ip)) { $script:ipSrc[$ip] = @() }
    $script:ipSrc[$ip] += $src
    if ($src -like "plain/*") { $script:plainN++ }
    elseif ($src -like "doh/*") { $script:dohN++ }
}

foreach ($srv in $Resolvers) {
    foreach ($t in "A", "AAAA") {
        try {
            $ans = @(Resolve-DnsName -Name $HostName -Type $t -Server $srv -DnsOnly -QuickTimeout -ErrorAction Stop |
                Where-Object { $_.Type -eq $t } | ForEach-Object { $_.IPAddress })
            Say ("plain {0,-10} {1,-5} {2}" -f $srv, $t, ($ans -join ","))
            foreach ($ip in $ans) { Add-Ip $ip "plain/$srv" }
        } catch {
            Say ("plain {0,-10} {1,-5} ERR {2}" -f $srv, $t, ($_.Exception.Message -replace '\s+', ' '))
        }
    }
}

try {
    $sys = @([System.Net.Dns]::GetHostAddresses($HostName) | ForEach-Object { $_.IPAddressToString })
    Say ("system           " + ($sys -join ","))
    foreach ($ip in $sys) { Add-Ip $ip "system" }
} catch { Say "system ERR $($_.Exception.Message)" }

foreach ($d in "cloudflare-dns.com/dns-query", "dns.google/resolve") {
    $name = $d.Split('/')[0]
    foreach ($t in "A", "AAAA") {
        $want = if ($t -eq "A") { 1 } else { 28 }
        try {
            $url = "https://{0}?name={1}&type={2}" -f $d, $HostName, $t
            $j = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Headers @{ accept = "application/dns-json" } -Uri $url).Content | ConvertFrom-Json
            $ans = @($j.Answer | Where-Object { $_.type -eq $want } | ForEach-Object { $_.data })
            Say ("doh {0,-22} {1,-5} status={2} {3}" -f $name, $t, $j.Status, ($ans -join ","))
            foreach ($ip in $ans) { Add-Ip $ip "doh/$name" }
        } catch { Say "doh $name $t ERR $($_.Exception.Message)" }
    }
}

$real = @($script:ipSrc.Keys)
if ($script:sinks.Count -gt 0 -and $real.Count -gt 0) {
    Finding "DNS" "PROBLEM" "DNS_SINKHOLED_BY_DEVICE" "sinks $($script:sinks -join ', ') while others return real addresses: this device's own resolution (Private DNS, VPN/DNS filter, blocklist) blocks the name [confidence HIGH]"
} elseif ($real.Count -eq 0) {
    Finding "DNS" "PROBLEM" "DNS_NO_ANSWERS" "no source returned an address [confidence MEDIUM]"
} elseif ($script:dohN -gt 0 -and $script:plainN -eq 0) {
    Finding "DNS" "PROBLEM" "DNS_FILTERED" "DoH answers but no plain resolver does: this network's DNS path filters the name [confidence HIGH]"
} else {
    Finding "DNS" "OK" "DNS_OK" "$($real.Count) address(es) resolved"
}

# ---------- TCP ----------
Say "== TCP $Port =="
$addr = @($real | Select-Object -First 8)
$tcpRes = @{}
foreach ($ip in $addr) {
    $tcpRes[$ip] = Test-Tcp $ip $Port
    Say ("{0,-42} {1} {2}" -f $ip, $Port, $tcpRes[$ip])
}
$reach = @($addr | Where-Object { $tcpRes[$_] -eq "OK" })
if ($addr.Count -gt 0 -and $reach.Count -eq 0) {
    $up80 = $null
    foreach ($ip in @($addr | Select-Object -First 4)) {
        if ((Test-Tcp $ip 80) -eq "OK") { $up80 = $ip; break }
    }
    if ($up80) {
        Finding "TCP" "PROBLEM" "PORT443_FILTERED_HOST_UP" "$up80 answers TCP/80 but drops TCP/$Port [confidence HIGH; a second network places the block]"
    } elseif ($netOk) {
        Finding "TCP" "PROBLEM" "IP_UNREACHABLE" "all addresses fail TCP/$Port while control hosts connect [confidence HIGH]"
    }
} elseif ($reach.Count -gt 0) {
    Finding "TCP" "OK" "TCP_OK" "connects to $($reach -join ', ')"
}

# ---------- TLS ----------
Say "== TLS =="
if ($reach.Count -gt 0) {
    $ip = $reach[0]
    $a = Test-Tls $ip $Port $HostName $false
    $b = Test-Tls $ip $Port $Control $false
    $v = Test-Tls $ip $Port $HostName $true
    Say "sni_host    : $a"
    Say "sni_control : $b"
    Say "verified    : $v"
    Say "no_sni      : not testable here (SslStream always sends SNI); use netdiag.py"
    if (-not $a.StartsWith("OK") -and $b.StartsWith("OK")) {
        Finding "TLS" "PROBLEM" "SNI_BLOCKING" "$ip completes TLS with SNI $Control but not $HostName [confidence HIGH]"
    } elseif (-not $a.StartsWith("OK")) {
        Finding "TLS" "PROBLEM" "TLS_FAILS" "no SNI variant completes TLS on $ip [confidence MEDIUM]"
    } elseif (-not $v.StartsWith("OK")) {
        Finding "TLS" "PROBLEM" "CERT_INVALID" "$ip certificate not trusted for ${HostName}: $v [confidence HIGH]"
    } else {
        Finding "TLS" "OK" "TLS_OK" "handshake completes with a trusted certificate"
    }
}

# ---------- HTTP (curl.exe, proxies bypassed, pinned per IP) ----------
Say "== HTTP =="
$fmt = "%{http_code} remote=%{remote_ip}"
$httpOut = @()
$sysOut = (& curl.exe --noproxy "*" -sS -o NUL --max-time 15 -w $fmt $Target 2>&1) -join " "
Say "system DNS: $sysOut"
$httpOut += $sysOut
foreach ($ip in $reach) {
    $o = (& curl.exe --noproxy "*" -sS -o NUL --max-time 15 --resolve "${HostName}:${Port}:${ip}" -w $fmt $Target 2>&1) -join " "
    Say "pinned $ip : $o"
    $httpOut += $o
}
if ($httpOut | Where-Object { $_ -match '^[23]\d\d ' }) {
    Finding "HTTP" "OK" "HTTP_OK" "request succeeds"
} elseif ($httpOut | Where-Object { $_ -match '^[45]\d\d ' }) {
    Finding "HTTP" "WARN" "HTTP_STATUS_ERROR" "server answered with an error status: application-level, not connectivity"
} elseif ($reach.Count -gt 0) {
    Finding "HTTP" "PROBLEM" "HTTP_FAILS_AFTER_TCP" "TCP connects but HTTPS requests fail"
}

# ---------- PAC ----------
Say "== PAC =="
if ($Pac) {
    $pacFile = Join-Path $Run "proxy.pac"
    & curl.exe --noproxy "*" -fsS --max-time 30 -o $pacFile $Pac 2>$null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $pacFile)) {
        Finding "PAC" "PROBLEM" "PAC_FETCH_FAILED" "could not download $Pac"
    } else {
        $text = Get-Content -Raw -Path $pacFile
        $hash = (Get-FileHash $pacFile -Algorithm SHA256).Hash.Substring(0, 16)
        Say ("PAC: {0} bytes sha256={1}" -f (Get-Item $pacFile).Length, $hash)
        if ($text -notmatch "FindProxyForURL") {
            Finding "PAC" "PROBLEM" "PAC_INVALID" "no FindProxyForURL in file (captive portal or error page?) [confidence HIGH]"
        } else {
            $eps = [regex]::Matches($text, 'PROXY\s+([\d.]+:\d+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
            Say "PROXY endpoints listed in PAC (NOT evaluated here):"
            foreach ($ep in $eps) {
                $r = (& curl.exe --proxy ("http://" + $ep) -sS -o NUL --max-time 15 -w "%{http_code}" $Target 2>&1) -join " "
                Say "  $ep -> target: $r"
            }
        }
    }
}

# ---------- VERDICT ----------
Say ""
Say "== VERDICT =="
$order = @{ LOCAL = 0; DNS = 1; TCP = 2; TLS = 3; HTTP = 4; PAC = 5 }
$probs = @($Findings | Where-Object { $_.level -eq "PROBLEM" } | Sort-Object { $order[$_.layer] })
if ($probs.Count -gt 0) {
    Say "PRIMARY (earliest failing layer): $($probs[0].code) - $($probs[0].text)"
    if ($probs.Count -gt 1) {
        Say ("Also: " + (($probs | Select-Object -Skip 1 | ForEach-Object { $_.code }) -join ", "))
    }
} else {
    Say "No network-path fault found from this device."
}
Say "Cannot prove from here: which party drops packets. Run from a second network to place the block."
$Findings | ConvertTo-Json | Set-Content -Path (Join-Path $Run "evidence.json")
Say "Output: $Run"
