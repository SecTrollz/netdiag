"""Offline release regression tests. Run with python -m unittest discover -s tests."""
import ipaddress
import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import execution
import dns_evidence
import local_dns
import proxy_android
import transport_routing
import tls_http
import investigation

ROOT = Path(__file__).resolve().parents[1]

class ReleaseTests(unittest.TestCase):
    def test_ascii_and_compile(self):
        for name in ("execution.py", "dns_evidence.py", "local_dns.py",
                     "proxy_android.py", "transport_routing.py", "tls_http.py",
                     "investigation.py", "control-reference.json"):
            raw = (ROOT / name).read_bytes()
            self.assertTrue(all(b in (9,10,13) or 32 <= b <= 126 for b in raw), name)
            if name.endswith(".py"):
                compile(raw, name, "exec")
            else:
                json.loads(raw)

    def test_manifest_detects_change(self):
        with tempfile.TemporaryDirectory() as d:
            ev = dns_evidence.Evidence(Path(d)/"evidence")
            f = ev.root/"sample.bin"
            f.write_bytes(b"\x00\xff")
            ev.seal("COLLECTED")
            self.assertEqual(dns_evidence.verify(ev.root), [])
            f.write_bytes(b"changed")
            self.assertIn("changed: sample.bin", dns_evidence.verify(ev.root))

    def test_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"state.json"
            execution.checkpoint(path, {"state":"RUNNING"})
            execution.checkpoint(path, {"state":"COMPLETE"})
            self.assertEqual(json.loads(path.read_text()), {"state":"COMPLETE"})

    def test_dns_scope(self):
        self.assertEqual(local_dns.scope(["192.168.0.0/30"], []),
                         ["192.168.0.1","192.168.0.2"])
        with self.assertRaises(ValueError):
            local_dns.scope(["8.8.8.0/24"], [])
        with self.assertRaises(ValueError):
            local_dns.scope(["10.0.0.0/8"], [])

    def test_dns_wire_question(self):
        data = local_dns.packet("example.com.", 12345)
        self.assertEqual(struct.unpack("!HHHHHH", data[:12]), (12345,256,1,0,0,0))
        self.assertEqual(data[12:], b"\x07example\x03com\x00\x00\x01\x00\x01")

    def test_dns_classification(self):
        response = {"status":"DNS_RESPONSE","name":"example.com.","rcode":0,"answers":1}
        self.assertEqual(local_dns.assess("192.168.0.1",[response],set()),
                         "UNLISTED_DNS_RESPONDER")
        self.assertEqual(local_dns.assess("192.168.0.1",[response],{"192.168.0.1"}),
                         "LISTED_DNS_RESPONDER")
        negative = dict(response,name="random.invalid.")
        self.assertEqual(local_dns.assess("192.168.0.1",[negative],{"192.168.0.1"}),
                         "RESERVED_NEGATIVE_NAME_ANSWERED")
        self.assertEqual(local_dns.assess("192.168.0.1",[{"status":"TIMEOUT"}],set()),
                         "NO_VALID_RESPONSE")

    def test_proxy_order(self):
        rows=proxy_android.routes("PROXY 192.168.0.1:8080; PROXY 192.168.0.1:8080; DIRECT")
        self.assertEqual([r["directive"] for r in rows],["PROXY","PROXY","DIRECT"])
        self.assertEqual([r["position"] for r in rows],[0,1,2])
        self.assertEqual(proxy_android.routes("PROXY user:pass@host:80")[0]["status"],"INVALID")

    def test_failed_transport(self):
        with patch.object(transport_routing,"attempt",return_value={"status":"TIMEOUT","elapsed_ms":5}):
            row=transport_routing.series("192.168.0.1",443,1,1)
        self.assertEqual(row["counts"],{"TIMEOUT":1})
        self.assertIsNone(row["median_connected_ms"])

    def test_attribution_not_invented(self):
        state={"stages":{},"transport":{"transport":[{"ip":"192.168.0.1",
              "port":443,"counts":{"TIMEOUT":3}}]}}
        report=investigation.correlate(state)
        self.assertEqual(report["attribution"],"NOT_ESTABLISHED")
        self.assertEqual(report["findings"][0]["code"],"TCP_CONNECTION_NOT_ESTABLISHED")

    def test_tls_endpoint(self):
        self.assertEqual(tls_http.endpoint("2001:db8::1",443),"[2001:db8::1]:443")
        self.assertEqual(tls_http.endpoint("192.0.2.1",443),"192.0.2.1:443")

if __name__ == "__main__":
    unittest.main()
