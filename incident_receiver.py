"""Loopback incident receiver for deployment behind an HTTPS reverse proxy."""

import argparse
import hmac
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import incident_reporting
import incident_transport as protocol


def store_notice(ledger, notice):
    case = dict(notice, received_at=notice["report_date_utc"], ownership="self_attested")
    saved = incident_reporting.save_case(ledger, "receiver:" + notice["case_id"], case)
    return incident_reporting.public_record(saved) == notice


def make_handler(ledger, token):
    class Receiver(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *args):
            # Avoid writing client IPs and request data to the receiver log.
            return

        def reply(self, status, data):
            content = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self):
            if self.path != protocol.PATH:
                self.reply(404, {"status": "not_found"})
                return
            authorization = self.headers.get("Authorization", "")
            if not hmac.compare_digest(authorization.encode("latin-1"), ("Bearer " + token).encode("ascii")):
                self.reply(401, {"status": "unauthorized"})
                return
            if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
                self.reply(415, {"status": "unsupported_payload"})
                return
            length = self.headers.get("Content-Length", "")
            if not length.isascii() or not length.isdigit() or len(length) > 5 or not 0 < int(length) <= protocol.MAX_BODY:
                self.reply(413, {"status": "invalid_length"})
                return
            try:
                body = self.rfile.read(int(length))
                if len(body) != int(length):
                    raise ValueError("Truncated request.")
                notice = json.loads(body)
                protocol.validate_notice(notice)
            except (ValueError, OSError, RecursionError):
                self.reply(400, {"status": "invalid_notice"})
                return
            try:
                accepted = store_notice(ledger, notice)
            except (OSError, sqlite3.Error):
                self.reply(503, {"status": "ledger_unavailable"})
                return
            if not accepted:
                self.reply(409, {"status": "conflicting_notice"})
                return
            self.reply(200, {"case_id": notice["case_id"], "status": "accepted"})

    return Receiver


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    ledger = args.ledger if args.ledger is not None else incident_reporting.default_ledger()
    token = os.environ.get("NETDIAG_INCIDENT_TOKEN")
    if not protocol.valid_token(token):
        parser.error("Configure NETDIAG_INCIDENT_TOKEN with a 32-256 character URL-safe secret.")
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port.")
    with HTTPServer(("127.0.0.1", args.port), make_handler(ledger, token)) as server:
        print(f"Incident receiver listening at 127.0.0.1:{args.port}{protocol.PATH}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
