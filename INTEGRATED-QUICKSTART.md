# Integrated NetDiag investigation

Use the existing investigation.py entry point for a combined investigation. The
legacy netdiag.py and platform scripts remain available.

Run from a directory containing the complete repository. No root is required.
On Termux, install Python, curl, OpenSSL and dnsutils with the normal package
manager. Traceroute and delv are used where available. Missing tools and denied
OS interfaces are recorded instead of silently treated as successful tests.

    python investigation.py --url https://example.com/ --output "$HOME/netdiag-evidence-01"

Launch the automatic device investigation with:

    python investigation.py

For local-only collection with an explicit evidence directory:

    python investigation.py --device-only --management-offline --output "$HOME/netdiag-device-01"

Device-only collection uses the supported local management interfaces. The report
lists identities, relationship status, reported roles, and evidence record IDs.
Effective permissions, administrative actions, and relationship history remain
unverified when the local records cannot establish them. Exit 1 indicates an
inconclusive or conflicting local result. Review summary.txt and final-report.json
even when the result is partial.

Choose a new output directory for each run. The operator label defaults to
"Local operator". Use --operator NAME to set a different label. Use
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

## Correlate a signed management export

Either investigation mode accepts `--signed-reference JSON SIGNATURE PUBLIC_KEY`.
Use a public key you have independently established belongs to the export
issuer. The signature covers the exact JSON bytes. The source is an export from
an authorized issuer and can be supplied without giving NETDIAG portal credentials.

Each `entra-device-management` claim in the JSON object's `claims` array supplies
`device_id` and `organization_id` (Entra UUIDs), the display name
`organization`, an ISO 8601 timestamp with timezone `observed_at`, `state`
(`active` or `ended`), and the string arrays `effective_permissions` and
`administrative_actions`. Permissions describe the snapshot. Action
descriptions should include the source event ID, timestamp and operation so
they can be checked against the original audit record.

NETDIAG links an export claim only to a matching local tenant and device pair.
An explicit ended snapshot is reported as historical. Active snapshots can
supply current permissions for up to 24 hours, subject to newer snapshots
and conflicts in the export. Recorded actions remain linked to their claims
after the current permission window expires. The report cites the signature
verification record, claim index and local transcript. A valid signature
identifies the signing key used. The issuer is responsible for the statements
and the export's coverage.

## Deploy live Entra collection

For unattended deployment, a tenant administrator can provision a confidential
Entra application with the application permissions below and grant admin
consent. Supply the app ID through `NETDIAG_GRAPH_CLIENT_ID` and inject its
credential from the deployment's secret store as `NETDIAG_GRAPH_CLIENT_SECRET`.
NETDIAG obtains a token directly from Microsoft and runs without a sign-in prompt.
Keep the credential in the managed deployment environment.

For deployments using delegated sign-in instead, configure a tenant-approved Microsoft Entra public
client with device-code sign-in enabled and delegated Graph read permissions for
the device, organization, Intune managed device, directory audit, and directory role queries
(`Device.Read.All`, `Organization.Read.All`,
`DeviceManagementManagedDevices.Read.All`, `AuditLog.Read.All`, and
`RoleManagement.Read.Directory`). Consent and Intune access are
controlled by the tenant. Set `NETDIAG_GRAPH_CLIENT_ID` in the deployment
environment to the public application ID. The researcher running the tool does
not need an export, Azure CLI, or any third-party Python dependencies.

Both modes use locally reported Entra device and tenant IDs for the read-only
queries. The delegated mode shows Microsoft's sign-in code when it needs
authorization. The normal report includes organization identity, registration
and Intune records, visible device action results, and per-query errors. Scope
denials and missing records are reported as such. Device registration data
does not describe effective administrator permissions or complete action history.

NETDIAG records Entra registration, Intune enrollment and sync timestamps,
and matching Entra audit events for a requested 30-day window. The service's
retention, access, and the current directory object ID determine coverage.
Directory role grants list device-specific actions, assignment and role IDs,
principals, scopes, and any conditions or exclusions the API returns. Graph
errors and pagination bounds are reported. These grants describe the directory
role evidence. Full per-person effective access also depends on principal and
group membership, conditional controls, and Intune RBAC.

## Deploy live Apple and Android inventory checks

NETDIAG enables the applicable check automatically when it can read a local
hardware serial and the deployment provides authorized API access. Supply
short-lived credentials through the deployment's secret store under
`NETDIAG_APPLE_ACCESS_TOKEN` for Apple Business Manager or
`NETDIAG_ANDROID_ACCESS_TOKEN` for Google Android Management. For Android, also
configure the authorized enterprise resource in `NETDIAG_ANDROID_ENTERPRISE`
as `enterprises/ID`. Credentials are excluded from evidence and diagnostic
child processes.

The report links matched inventory records to the local serial transcript and
includes available enrollment, release, and last-device-status timestamps.
Only records matching the device are saved. Missing serials, denied requests,
page limits, and empty scoped inventories appear as distinct results. Apple
Business Manager inventory and Android Management device records cover the
provisioned services. MDM audit logs, administrator authority, and earlier
organizational relationships may require separate provider access.


The Apple collector uses the serial filter on the organization inventory,
then reads the matching device resource for its release date. If assigned,
it also reads the device's assigned management service using Apple's
read-only endpoint. The Android collector includes previous enrollment
resource names and policy sync time when Google exposes them. It follows up
on up to five previous records in the same enterprise and checks the serial
again before including their timestamps. Missing prior records are reported. They do not
provide an administrator audit trail.

Provider contracts used for these checks:

- [Apple organization devices](https://developer.apple.com/documentation/applebusinessapi/get-org-devices)
- [Apple device attributes and release date](https://developer.apple.com/documentation/applebusinessapi/orgdevice/attributes-data.dictionary)
- [Apple assigned management service](https://developer.apple.com/documentation/applebusinessapi/get-the-assigned-server-information-for-an-orgdevice)
- [Google Android Management discovery document](https://androidmanagement.googleapis.com/$discovery/rest?version=v1)
- [Microsoft directory audit API](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0)

## Report suspected unauthorized device management

Add `--report-incident` to a new investigation, or run intake on a report
you already have:

    python investigation.py --report-incident-from netdiag-evidence-01

The operator can cancel the intake. An incident is recorded when the operator
states they acquired the device by purchase or lawful gift and says the
management was both unexpected and unauthorized. For gifts, intake separately
asks whether the transfer happened in Texas and whether a written agreement
was attached at transfer. The answers document the operator's account. They
cannot independently establish ownership, consent, legality, or the effect
of a contract. The intake checks the sealed evidence bundle before it records
any statements.

By default, reports go to the private ledger at
`~/.netdiag/incident-ledger.sqlite3`. On a maintainer's collection host, set
`NETDIAG_INCIDENT_LEDGER` or pass `--incident-ledger PATH` to use a common
ledger. Open the maintainer inbox with:

    python investigation.py --incident-inbox

Accepted reports appear in the inbox immediately. Add `--incident-watch` to
stream notices to the maintainer's running terminal. The ledger retains a
minimal incident notice and a private duplicate-detection key. The operator's
answers and optional draft stay in a private case folder next to their own
evidence bundle. Keep the ledger and case folder in private locations. The
optional consent-withdrawal request is saved as a draft
for the operator to address and send. NETDIAG does not email it, change device
settings, or contact the management portal through the reporting workflow.

The operator previews the exact redacted JSON and can save it for public
archiving. To mirror the same record onto independent archive directories,
repeat `--incident-archive-dir PATH` when starting intake. NETDIAG shows the
destinations and confirms the copy separately. An archive host can serve
those directories. NETDIAG does not configure hosting or submit the record
to a third-party web archive. The public JSON contains no contact details,
device identifiers, organization names, private answers, or evidence hashes.
It describes a self-reported dispute and the general technical observation.

### Collect approved notices centrally from multiple devices

On the maintainer host, supply `NETDIAG_INCIDENT_TOKEN` from the deployment's
secret store. Use a random URL-safe value of 32 or more characters. Run the
receiver and place it behind an HTTPS reverse proxy that forwards
`POST /v1/incidents` to its loopback port. Configure the proxy with ordinary
request limits and avoid logging authorization headers or request bodies.

    python incident_receiver.py --ledger /path/to/private/ledger.sqlite3 --port 8765
    python investigation.py --incident-inbox --incident-watch --incident-ledger /path/to/private/ledger.sqlite3

On participating devices, supply the same token securely and configure
`NETDIAG_INCIDENT_RECEIVER` to the full HTTPS endpoint ending in
`/v1/incidents`. Incident intake shows the destination and the exact notice
before asking whether to submit it. It sends the same limited fields used
for archive exports. The central receiver does not accept evidence,
contact details, free-text allegations, or withdrawal drafts. Its ledger
records self-reported notices and does not verify an allegation.

Failed or unconfirmed submissions retain their approved notice in the
local case directory. Once connectivity or configuration is restored, retry
with the path printed by intake:

    python investigation.py --retry-incident-delivery PATH_TO_RECEIVER_DELIVERY_JSON

Retry uses the original notice and checks that the configured receiver
still matches the approved destination. Repeated delivery of the same
notice does not add a second inbox entry. Archive mirroring remains an
independent choice in the intake.

### Cloudflare Workers deployment

The `netdiag-incident-receiver` Worker at
`https://mdmcheck.byteswamp.com/v1/incidents` uses the private
`netdiag-incidents` D1 ledger. Cloudflare Workers Builds deploys from
`SecTrollz/netdiag` on `main`, with its project root in `cloudflare/`.
Deploying the Worker does not publish incident notices to an archive.

For submissions, configure `NETDIAG_INCIDENT_RECEIVER` with that URL and
`NETDIAG_INCIDENT_TOKEN` with the sender credential. The maintainer uses a
separate `NETDIAG_INBOX_TOKEN` to list or watch the private inbox:

    python investigation.py --incident-inbox --incident-cloud --incident-watch

For development, test the Worker with `cd cloudflare && npm ci && npm test`.
The `cloudflare/schema.sql` file describes the D1 ledger schema.

### Browser intake on MDM Check

Visitors can open [mdmcheck.byteswamp.com](https://mdmcheck.byteswamp.com/)
without installing NETDIAG or receiving a submission credential. The front end
asks about ownership, expectations, authorization, and known agreements. It can
prepare a withdrawal request entirely in the browser. It previews the redacted
notice and lets visitors download it or explicitly submit it to the private D1
inbox. The browser cannot inspect local management state, so browser notices
record that technical status as unresolved. Device investigation remains
available through the NETDIAG command-line tool.

The browser intake validates the Cloudflare Turnstile challenge on the Worker
for the MDM Check hostname and intake action. Its secret is kept in a Worker
binding. The browser never receives the CLI submission secret or the maintainer
inbox credential. Browser submission does not publish an archive record or
send the withdrawal request.
