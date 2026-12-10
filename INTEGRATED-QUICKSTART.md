# Integrated NetDiag investigation

Use the existing investigation.py entry point for a combined investigation. The
legacy netdiag.py and platform scripts remain available.

Run from a directory containing the complete repository. No root is required.
On Termux, install Python, curl, OpenSSL and dnsutils with the normal package
manager. Traceroute and delv are used where available. Missing tools and denied
OS interfaces are recorded instead of silently treated as successful tests.

    python investigation.py --url https://example.com/ --output "$HOME/netdiag-evidence-01"

The output directory must not exist. The program asks for an operator label on
an interactive terminal. Use --operator NAME to supply one explicitly. Use
--ip ADDRESS only for an independently established address you are authorized
to test. Use --ca-bundle FILE, --spki-pin SHA256_PIN, and --body-sha256 HEX_HASH
for externally established trust references. An explicitly authorized HTTPS
proxy can be supplied with --authorized-proxy https://host:port.

The investigation queries public DNS resolvers and public control services. It
runs read-only management probes available on the local platform. Use only on
endpoints, devices and networks you are authorized to investigate. Network
measurements are not proof of ownership or permission. No OS routing, device
management or trust-store settings are changed by the integrated investigation.

Start with final-report.json for the recommendation, tested arguments, address
provenance, path inventory, management evidence and findings. The remaining
JSON files and command transcripts provide underlying observations. The raw
curl arguments establish the tested connection configuration; if an expected
body hash was supplied, independently check that hash on subsequent downloads.
The recorded CA bundle and fingerprint must originate from a trusted source.
A direct connection can still traverse organization-managed infrastructure.

Verify the evidence manifest:

    python dns_evidence.py --verify --output "$HOME/netdiag-evidence-01"

An unchanged manifest demonstrates consistency with the recorded file hashes,
not authorship. Store its hash separately in trusted storage if needed.

Run regression and local HTTPS integration tests:

    python -m unittest discover -s tests -v

The integration suite uses a loopback TLS server with a generated test
certificate, checks authentication and body integrity, and reproduces a DNS
failure for a reserved test hostname. Native Android, management portal access,
live DNSSEC validation and real DPI equipment require their own test environment.
