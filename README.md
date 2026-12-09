# netdiag

## android-termux-netdiag.sh

Diagnoses why one HTTPS URL won't load from a Termux phone. No root required.

### Usage

```
./netdiag.sh <https-url> [pac-url-or-file]
```

Run it with no arguments and it will prompt you. Leave the PAC blank to skip PAC testing.

### What it checks

Each layer runs in order, and the verdict names the first one that fails.

1. **Local.** Control hosts (example.com, 1.1.1.1, 8.8.8.8, 9.9.9.9) reached directly. This separates "the target is down" from "this phone has no internet."
2. **DNS.** The name is resolved through several plain resolvers over UDP and TCP, through the device resolver, and through DNS-over-HTTPS. Disagreement between them is reported.
3. **TCP.** Every address found is tested on port 443, and on port 80 if 443 fails.
4. **TLS.** Handshakes with the real SNI, no SNI, a control SNI, and full certificate verification.
5. **HTTP.** Direct requests, through system DNS and pinned to each IP.
6. **PAC.** The PAC is fetched and evaluated. Every proxy it returns is tested against both the target and the control.
7. **Route.** Traceroute or tracepath, informational only.

### Reading the verdict

- If the system resolver returns `0.0.0.0` while other sources return real addresses, something on this phone is blocking the name. Check Private DNS, any DNS filter, and any blocklist profile.
- If port 80 answers and port 443 times out, the host is up and 443 is filtered somewhere on the path or at the server.
- If the PAC's proxies fail while the direct path works, the PAC is not the cause.

### Limits

- It cannot tell who is dropping packets: carrier, router, or server. Run it from a second network to narrow that down.
- Traceroute silence does not prove a broken route. Non-root tracing uses UDP and ICMP only.
- PAC rules that depend on IP address or `myIpAddress()` reflect this device only.
- Results describe this device, this network, at this moment.

### Output

Each run writes to `~/network-forensics/<timestamp>/`:

- `report.txt`: full log
- `evidence.json`: structured results and findings
- `proxy.pac`: the PAC as fetched

## Security note

Public free-proxy PAC files route your traffic through unknown operators. Do not fetch anything you intend to trust through them.
