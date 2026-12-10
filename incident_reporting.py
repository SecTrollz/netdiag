"""Consent-dispute intake and user-reviewed records based on sealed evidence."""

import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from dns_evidence import digest, utc, verify
from execution import checkpoint
import incident_transport


def default_ledger():
    configured = os.environ.get("NETDIAG_INCIDENT_LEDGER")
    return Path(configured) if configured else Path.home() / ".netdiag" / "incident-ledger.sqlite3"


def choose(question, answers):
    while True:
        answer = input(f"{question} [{'/'.join(answers)}/cancel] ").strip().lower()
        if answer == "cancel":
            raise EOFError
        if answer in answers:
            return answer
        print("Enter one of the listed choices.")


def intake():
    yes_no = ("yes", "no", "unsure")
    acquisition = choose("Do you own this device through purchase or a lawful gift?",
                         ("purchase", "gift", "neither", "unsure"))
    if acquisition not in ("purchase", "gift"):
        return None
    texas_gift = choose("Was the gift transferred in Texas?", yes_no) if acquisition == "gift" else None
    gift_agreement = (choose("Was a written agreement attached to the gift at transfer?", yes_no)
                      if texas_gift == "yes" else None)
    agreement = choose("Are you aware of any agreement that could authorize device management?", yes_no)
    authorized = choose("Did you ever authorize the device management you are reporting?", yes_no)
    expected = choose("Did you expect this device to be managed?", yes_no)
    if authorized != "no" or expected != "no":
        return None
    draft = choose("Prepare a private consent-withdrawal and review request for you to send?", yes_no)
    return {
        "source": "operator_self_attestation",
        "acquisition": acquisition,
        "gift_transferred_in_texas": texas_gift,
        "written_agreement_at_gift_transfer": gift_agreement,
        "known_management_agreement": agreement,
        "management_authorized": authorized,
        "management_expected": expected,
        "prepare_withdrawal_draft": draft == "yes",
    }


def management_observation(report):
    local = report.get("autonomous_management", {}).get("local_management")
    if local == "CONFLICTING":
        return "conflicting_management_indicators"
    graph = report.get("graph_management", {}).get("devices", [])
    mobile = report.get("mobile_management", {}).get("providers", [])
    if local == "REPORTED_ACTIVE" or any(
        row.get("management") == "INTUNE_RECORD_FOUND" for row in graph
    ) or any(
        row.get("assessment") == "MATCHING_INVENTORY_RECORD" for row in mobile
    ):
        return "management_or_inventory_indicators_reported"
    if local == "REPORTED_ABSENT":
        return "local_probe_reported_absence"
    return "management_status_unresolved"


def read_bundle(root):
    root = Path(root)
    if not root.is_dir():
        raise ValueError("The evidence directory is unavailable.")
    manifest = root / "manifest.json"
    report = root / "final-report.json"
    if any(path.is_symlink() or not path.is_file() for path in (manifest, report)):
        raise ValueError("A sealed evidence bundle with a final report is required.")
    manifest_bytes = manifest.read_bytes()
    evidence_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if verify(root):
        raise ValueError("The evidence bundle did not pass manifest verification.")
    report_bytes = report.read_bytes()
    expected = json.loads(manifest_bytes)["files"]["final-report.json"]["sha256"]
    if digest(manifest) != evidence_hash or hashlib.sha256(report_bytes).hexdigest() != expected:
        raise ValueError("The evidence bundle changed while it was being read.")
    data = json.loads(report_bytes)
    if not isinstance(data, dict):
        raise ValueError("The evidence bundle has an invalid final report.")
    return evidence_hash, management_observation(data)


def open_ledger(path):
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.close(fd)
    return sqlite3.connect(path, timeout=10)


def add_case(ledger, evidence_hash, observation):
    candidate = {
        "schema_version": 1,
        "case_id": uuid4().hex,
        "received_at": utc(),
        "status": incident_transport.STATUS,
        "ownership": "self_attested",
        "legal_determination": "not_assessed",
        "technical_observation": observation,
    }
    return save_case(ledger, evidence_hash, candidate)


def save_case(ledger, key, case):
    with closing(open_ledger(ledger)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS incidents (evidence_sha256 TEXT PRIMARY KEY, intake TEXT NOT NULL)"
        )
        db.execute("INSERT OR IGNORE INTO incidents VALUES (?, ?)", (key, json.dumps(case)))
        row = db.execute("SELECT intake FROM incidents WHERE evidence_sha256 = ?", (key,)).fetchone()
    return json.loads(row[0])


def public_record(case):
    return {
        "schema_version": 1,
        "case_id": case["case_id"],
        "report_date_utc": case["received_at"][:10],
        "status": case["status"],
        "statement": incident_transport.STATEMENT,
        "technical_observation": case["technical_observation"],
        "legal_determination": "not_assessed",
    }


def withdrawal_draft(case):
    agreement = case["attestation"]["known_management_agreement"]
    context = {
        "yes": "I am aware there may be an agreement relevant to this device. Please identify the provision you rely on.",
        "no": "I am unaware of any agreement authorizing this management. Please provide any record you rely on.",
        "unsure": "I am unsure whether any agreement applies. Please send the relevant documents and explain their effect.",
    }[agreement]
    return {
        "subject": "Request to review device management and withdrawal of any consent relied on",
        "body": (
            "Hello,\n\nI believe I own the device identified below. I did not expect or authorize the management "
            "I am reporting. " + context + "\n\n"
            "To the extent you rely on my consent for device management or related data processing, I withdraw "
            "that consent. Please confirm receipt and tell me which organization manages the device, when the "
            "relationship began, what authority or agreement you rely on, and what information you hold about it. "
            "If you believe you have another legal basis or an applicable contract, please identify it in writing.\n\n"
            "Please explain how to resolve or remove the management safely and confirm the outcome in writing. "
            "Please preserve the relevant enrollment and consent records and do not remotely wipe or reset the device.\n\n"
            "[Your name]\n[Device reference you choose to share privately]\n[Reply contact]"
        ),
    }


def notices_since(ledger, cursor=0):
    ledger = Path(ledger).expanduser()
    if not ledger.is_file():
        return []
    with closing(sqlite3.connect(ledger.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='incidents'").fetchone() is None:
            return []
        rows = db.execute("SELECT rowid, intake FROM incidents WHERE rowid > ? ORDER BY rowid",
                          (cursor,)).fetchall()
    return [(rowid, public_record(json.loads(payload))) for rowid, payload in rows]


def list_notices(ledger):
    return [notice for _, notice in notices_since(ledger)]


def watch_notices(ledger):
    cursor = 0
    while True:
        for cursor, notice in notices_since(ledger, cursor):
            print(json.dumps(notice), flush=True)
        time.sleep(2)


def run(root, ledger, archive_dirs=()):
    root = Path(root).resolve()
    ledger = Path(ledger).expanduser().resolve()
    mirrors = tuple(dict.fromkeys(Path(folder).expanduser().resolve() for folder in archive_dirs))
    if any(path.is_relative_to(root) for path in (ledger, *mirrors)):
        raise ValueError("Use a ledger and archive directories outside the sealed evidence bundle.")

    evidence_hash, observation = read_bundle(root)
    print("Eligible answers will create a minimal notice in the configured maintainer ledger.")
    print("Your detailed answers stay with your local evidence. You can cancel at any intake question.")
    try:
        answers = intake()
    except EOFError:
        print("Incident intake cancelled.")
        return
    if answers is None:
        print("No incident recorded. This intake requires asserted ownership and unexpected, unauthorized management.")
        return

    notice = add_case(ledger, evidence_hash, observation)
    case = dict(notice, attestation=answers, evidence_manifest_sha256=evidence_hash)
    case_dir = root.parent / ("netdiag-incident-" + case["case_id"])
    case_dir.mkdir(mode=0o700, exist_ok=True)
    checkpoint(case_dir / "private-record.json", case)
    print(f"Intake recorded in the maintainer ledger as {case['case_id']}.")
    print(f"Private case files: {case_dir}")
    if case["attestation"]["prepare_withdrawal_draft"]:
        checkpoint(case_dir / "withdrawal-draft.json", withdrawal_draft(case))
        print("Private withdrawal request draft saved.")

    archive = public_record(case)
    destination = os.environ.get("NETDIAG_INCIDENT_RECEIVER")
    if destination:
        try:
            destination = incident_transport.receiver_url(destination)
            print(f"Maintainer receiver: {destination}")
            print(json.dumps(archive, indent=2))
            if choose("Send this redacted notice to the maintainer?", ("yes", "no")) == "yes":
                pending = incident_transport.queue(case_dir, destination, archive)
                result = incident_transport.deliver(pending)
                print(f"Maintainer delivery: {result}")
                if result != "DELIVERED":
                    print(f"Approved notice queued for retry: {pending}")
        except EOFError:
            print("Maintainer delivery declined.")
            return
        except (OSError, ValueError) as exc:
            print(f"Maintainer delivery unavailable: {exc}")
    print("Public record preview:")
    print(json.dumps(archive, indent=2))
    try:
        approval = choose("Save this exact redacted JSON for public archiving?", ("yes", "no"))
        if approval != "yes":
            return
        checkpoint(case_dir / "public-record.json", archive)
        if mirrors:
            print("Configured archive directories:")
            for folder in mirrors:
                print(folder)
            approval = choose("Copy this record to these directories, which may be publicly served?", ("yes", "no"))
            if approval == "yes":
                failures = []
                for folder in mirrors:
                    destination = folder / ("netdiag-" + case["case_id"] + ".json")
                    try:
                        checkpoint(destination, archive)
                    except OSError as exc:
                        failures.append(f"{folder}: {exc}")
                    else:
                        print(f"Archive copy saved: {destination}")
                if failures:
                    raise ValueError("Some archive copies could not be saved: " + "; ".join(failures))
    except EOFError:
        print("Archive export cancelled.")
