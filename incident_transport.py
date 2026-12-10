"""Send an approved, redacted incident notice to a configured HTTPS receiver."""

import json
import os
import re
import sys
import time
from datetime import date
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from execution import checkpoint

STATUS = "reported_unauthorized_device_management"
STATEMENT = "A person reporting ownership stated that the device management was unexpected and unauthorized."
OBSERVATIONS = frozenset({
    "conflicting_management_indicators",
    "management_or_inventory_indicators_reported",
    "local_probe_reported_absence",
    "management_status_unresolved",
})
PATH = "/v1/incidents"
MAX_BODY = 4096


def validate_notice(notice):
    expected = {"schema_version", "case_id", "report_date_utc", "status", "statement",
                "technical_observation", "legal_determination"}
    if not isinstance(notice, dict) or set(notice) != expected:
        raise ValueError("Unexpected incident notice fields.")
    if (type(notice["schema_version"]) is not int or notice["schema_version"] != 1
            or not all(isinstance(notice[key], str) for key in expected - {"schema_version"})
            or not re.fullmatch(r"[0-9a-f]{32}", notice["case_id"])
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", notice["report_date_utc"])
            or notice["status"] != STATUS or notice["statement"] != STATEMENT
            or notice["technical_observation"] not in OBSERVATIONS
            or notice["legal_determination"] != "not_assessed"):
        raise ValueError("Invalid redacted incident notice.")
    date.fromisoformat(notice["report_date_utc"])


def valid_token(token):
    return isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token) is not None


def receiver_url(value):
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.path != PATH
            or parts.query or parts.fragment or any(ord(char) <= 32 for char in value)):
        raise ValueError("Incident receiver must be an HTTPS URL ending in /v1/incidents.")
    _ = parts.port
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def queue(directory, destination, notice):
    validate_notice(notice)
    path = Path(directory) / "receiver-delivery.json"
    prior = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    if prior.get("destination") == destination and prior.get("notice") == notice:
        return path
    checkpoint(path, {"destination": receiver_url(destination), "notice": notice, "delivery": "PENDING"})
    return path


def deliver(path):
    path = Path(path)
    record = json.loads(path.read_text(encoding="utf-8"))
    destination = receiver_url(record["destination"])
    notice = record["notice"]
    validate_notice(notice)
    if destination != os.environ.get("NETDIAG_INCIDENT_RECEIVER"):
        raise ValueError("The approved destination differs from the configured receiver.")
    if record.get("delivery") == "DELIVERED":
        return "DELIVERED"
    token = os.environ.get("NETDIAG_INCIDENT_TOKEN")
    if not valid_token(token):
        return "CREDENTIAL_UNAVAILABLE"
    request = Request(destination, data=json.dumps(notice).encode("utf-8"), method="POST",
                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=10) as response:
            raw = response.read(MAX_BODY + 1)
            ack = json.loads(raw) if len(raw) <= MAX_BODY else None
    except HTTPError as exc:
        with exc:
            return "HTTP_" + str(exc.code)
    except (URLError, OSError, ValueError):
        return "UNCONFIRMED"
    if ack != {"case_id": notice["case_id"], "status": "accepted"}:
        return "UNCONFIRMED"
    record["delivery"] = "DELIVERED"
    checkpoint(path, record)
    return "DELIVERED"

def inbox_page(destination, token, cursor):
    request = Request(destination + f"?after={cursor}", headers={"Authorization": "Bearer " + token})
    limit = MAX_BODY * 100
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=10) as response:
            raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("Cloud inbox response exceeded its size limit.")
        payload = json.loads(raw)
    except HTTPError as exc:
        with exc:
            raise ValueError(f"Cloud inbox returned HTTP {exc.code}.") from None
    if not isinstance(payload, dict):
        raise ValueError("Invalid cloud inbox response.")
    notices = payload.get("notices")
    next_cursor = payload.get("next_cursor")
    if (not isinstance(notices, list) or len(notices) > 100
            or type(next_cursor) is not int or next_cursor < cursor
            or bool(notices) != (next_cursor > cursor)):
        raise ValueError("Invalid cloud inbox page.")
    for notice in notices:
        validate_notice(notice)
    return notices, next_cursor


def cloud_inbox(watch):
    destination = receiver_url(os.environ.get("NETDIAG_INCIDENT_RECEIVER", ""))
    token = os.environ.get("NETDIAG_INBOX_TOKEN")
    if not valid_token(token):
        raise ValueError("The Cloudflare inbox read credential is unavailable.")
    cursor = 0
    records = []
    while True:
        try:
            notices, cursor = inbox_page(destination, token, cursor)
        except OSError:
            if not watch:
                raise
            print("Cloud inbox is temporarily unavailable. Retrying.", file=sys.stderr)
            time.sleep(5)
            continue
        if watch:
            for notice in notices:
                print(json.dumps(notice), flush=True)
        else:
            records.extend(notices)
        if len(notices) == 100:
            continue
        if not watch:
            return records
        time.sleep(2)
