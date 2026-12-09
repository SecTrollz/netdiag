# netdiag

Layered, no-root diagnosis of why one HTTPS URL won't load. Checks DNS, TCP, TLS, HTTP and PAC routes, then names the first layer that fails.

There are six versions, one per platform. They run the same layers, with differences in what each can test.

No root required. Each version uses only what ships with its platform, plus Python 3 for `netdiag.py` and Node.js for PAC route evaluation in `netdiag.sh` and `netdiag.py`.

## Files

| File | Platform | Coverage |
|---|---|---|
| `netdiag.sh` | Termux on Android (bash) | Full. Includes PAC route evaluation (needs Node.js). |
| `netdiag.py` | Windows, macOS, Linux, Termux (Python 3) | Full. Includes PAC route evaluation (needs Node.js). |
| `netdiag.ps1` | Windows 10/11 PowerShell 5.1 or 7+ | DNS, TCP, TLS (no no-SNI), HTTP, PAC fetch |
| `netdiag.cmd` | Windows Command Prompt | Minimal: `nslookup` and pinned `curl.exe` only |
| `netdiag-macos.zsh` | macOS zsh | DNS, TCP, TLS (no no-SNI), HTTP, PAC fetch |
| `netdiag-debian.sh` | Debian/Ubuntu bash | DNS, TCP, TLS (no no-SNI), HTTP, PAC fetch |

`netdiag.ps1`, `netdiag-macos.zsh` and `netdiag-debian.sh` list the PROXY endpoints in a PAC and test them, but do not evaluate which route the PAC chooses. `netdiag.sh` and `netdiag.py` do evaluate it.

## Usage

```
./netdiag.sh https://host/path [pac-url]                 (Termux)
python3 netdiag.py https://host/path [pac-url-or-file]
./netdiag-macos.zsh https://host/path [pac-url]
bash netdiag-debian.sh https://host/path [pac-url]
powershell -ExecutionPolicy Bypass -File .\netdiag.ps1 -Target https://host/path [-Pac https://.../proxy.pac]
netdiag.cmd https://host/path            (then: netdiag.cmd https://host/path <ipv4> ...)
```

Port 443 is assumed. IPv4 is used for the TCP and TLS checks in the shell versions.

## What the layers mean

1. **LOCAL**: control hosts (1.1.1.1, 8.8.8.8, 9.9.9.9) reached directly. Separates "target is down" from "no internet here."
2. **DNS**: the name is resolved through several resolvers and DNS-over-HTTPS. A `0.0.0.0` answer from the system resolver while others return a real address means something on this device is blocking the name.
3. **TCP**: connect to every address found. If port 443 fails and port 80 works, the host is up and 443 is filtered.
4. **TLS**: handshake with the real SNI, a control SNI, and a fully verified certificate. A failure only with the real SNI points to SNI-based blocking.
5. **HTTP**: a real request, both through system DNS and pinned to each IP.
6. **PAC**: fetch, validate and hash the file. `netdiag.py` also tests each route against the target and a control.

## Reading the verdict

The verdict lists the earliest failing layer as PRIMARY, followed by any other problems. Each finding carries a confidence level.

## Limits

- It cannot say who is dropping packets: carrier, router, or server. Run it from a second network to narrow that down.
- Traceroute silence does not prove a broken route.
- PAC rules based on IP address or `myIpAddress()` reflect the device it runs on.
- Results describe one device, one network, at one moment.
- `netdiag.cmd` and `netdiag.ps1` have not yet executed in a Windows environment during development. Treat their first run as a test.
- The macOS script has not been executed in a macOS environment during development. 

## Output

Each run writes to `~/network-forensics/<timestamp>/`:

- `report.txt`: full log
- `evidence.json`: structured findings (`netdiag.sh`, `netdiag.py`, `netdiag.ps1`)

## Security

Public free-proxy PAC files route your traffic through unknown operators. Do not fetch anything you intend to trust through them. Test results through such a proxy show reachability only.
