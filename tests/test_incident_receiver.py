import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import incident_receiver
import incident_reporting
import incident_transport as protocol


def sample_notice():
    return {
        "schema_version": 1,
        "case_id": "a" * 32,
        "report_date_utc": "2026-12-10",
        "status": protocol.STATUS,
        "statement": protocol.STATEMENT,
        "technical_observation": "management_status_unresolved",
        "legal_determination": "not_assessed",
    }


class IncidentTransportTests(unittest.TestCase):
    def test_queue_cannot_send_to_a_different_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = protocol.queue(tmp, "https://maintainer.example/v1/incidents", sample_notice())
            with patch.dict(os.environ, {"NETDIAG_INCIDENT_RECEIVER": "https://other.example/v1/incidents"}), patch(
                "incident_transport.build_opener"
            ) as opener:
                with self.assertRaisesRegex(ValueError, "approved destination differs"):
                    protocol.deliver(path)
            opener.assert_not_called()

    def test_rejects_private_or_unstructured_notice_fields(self):
        invalid = [
            dict(sample_notice(), serial_number="private"),
            dict(sample_notice(), statement="free text"),
            dict(sample_notice(), report_date_utc="2026-02-30"),
        ]
        for notice in invalid:
            with self.subTest(notice=notice), self.assertRaises(ValueError):
                protocol.validate_notice(notice)
        for url in ("http://maintainer.example/v1/incidents", "https://user@maintainer.example/v1/incidents"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                protocol.receiver_url(url)

    @unittest.skipUnless(shutil.which("openssl"), "openssl required for local TLS test")
    def test_real_https_delivery_authorization_retry_and_shared_inbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = root / "maintainer.sqlite3"
            key, cert = root / "key.pem", root / "cert.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                "-keyout", str(key), "-out", str(cert),
            ], check=True, capture_output=True)
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert, key)
            token = "A" * 40
            with HTTPServer(("127.0.0.1", 0), incident_receiver.make_handler(ledger, token)) as server:
                server.socket = server_tls.wrap_socket(server.socket, server_side=True)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    endpoint = f"https://localhost:{server.server_port}/v1/incidents"
                    env = {"NETDIAG_INCIDENT_RECEIVER": endpoint, "SSL_CERT_FILE": str(cert)}
                    source_a = protocol.queue(root / "client-a", endpoint, sample_notice())
                    with patch.dict(os.environ, env | {"NETDIAG_INCIDENT_TOKEN": "B" * 40}):
                        self.assertEqual(protocol.deliver(source_a), "HTTP_401")
                    self.assertEqual(incident_reporting.list_notices(ledger), [])
                    self.assertEqual(json.loads(source_a.read_text())["delivery"], "PENDING")
                    with patch.dict(os.environ, env | {"NETDIAG_INCIDENT_TOKEN": token}):
                        self.assertEqual(protocol.deliver(source_a), "DELIVERED")
                        # Simulate a sender retrying after the receiver accepted its earlier submission.
                        retry = protocol.queue(root / "retry", endpoint, sample_notice())
                        self.assertEqual(protocol.deliver(retry), "DELIVERED")
                        other = dict(sample_notice(), case_id="b" * 32)
                        source_b = protocol.queue(root / "client-b", endpoint, other)
                        self.assertEqual(protocol.deliver(source_b), "DELIVERED")

                    client_tls = ssl.create_default_context(cafile=str(cert))
                    invalid = Request(endpoint, data=json.dumps(dict(sample_notice(), private="do not retain")).encode(),
                                      headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                    with self.assertRaises(HTTPError) as failure:
                        urlopen(invalid, context=client_tls, timeout=5)
                    self.assertEqual(failure.exception.code, 400)
                    failure.exception.close()
                    self.assertEqual(incident_reporting.list_notices(ledger), [sample_notice(), other])
                    self.assertNotIn(token, source_a.read_text())
                finally:
                    server.shutdown()
                    thread.join()
