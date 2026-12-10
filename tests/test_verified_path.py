import json
import tempfile
import unittest
from pathlib import Path

import verified_path


class FakeEvidence:
    def __init__(self, root, metadata, body=b"sample", exit_code=0):
        self.root = root
        self.metadata = metadata
        self.body = body
        self.exit_code = exit_code

    def run(self, label, argv, timeout=30):
        if self.body is not None:
            Path(argv[argv.index("--output") + 1]).write_bytes(self.body)
        return {"id": label, "exit": self.exit_code}, json.dumps(self.metadata)


class VerifiedPathTests(unittest.TestCase):
    def check(self, metadata, body=b"sample", expected=None, exit_code=0):
        with tempfile.TemporaryDirectory() as folder:
            ev = FakeEvidence(Path(folder), metadata, body, exit_code)
            return verified_path.recover(ev, "https://example.com/", [],
                                         None, None, expected, [], 2)

    def test_verified_baseline(self):
        result = self.check({"ssl_verify_result": 0, "http_code": 200,
                             "time_total": 0.1})
        self.assertEqual(result["recommended_route"], "direct-system")
        self.assertIn("=https", result["configuration_argv"])
        self.assertFalse(result["physical_route_verified"])
        self.assertFalse(result["controlled_failure_reproduced"])

    def test_missing_body(self):
        result = self.check({"ssl_verify_result": 0, "http_code": 200,
                             "time_total": 0.1}, body=None)
        self.assertIsNone(result["recommended_route"])

    def test_wrong_digest(self):
        result = self.check({"ssl_verify_result": 0, "http_code": 200,
                             "time_total": 0.1}, expected="0" * 64)
        self.assertIsNone(result["recommended_route"])

    def test_certificate_failure(self):
        result = self.check({"ssl_verify_result": 60, "http_code": 200,
                             "time_total": 0.1})
        self.assertIsNone(result["recommended_route"])

    def test_bad_metadata(self):
        self.assertIsNone(self.check([])["recommended_route"])
        self.assertIsNone(self.check({"ssl_verify_result": 0,
            "http_code": None, "time_total": 0.1})["recommended_route"])

    def test_invalid_time(self):
        result = self.check({"ssl_verify_result": 0, "http_code": 200,
                             "time_total": float("nan")})
        self.assertIsNone(result["recommended_route"])

    def test_transport_failure(self):
        result = self.check({"ssl_verify_result": 0, "http_code": 200,
                             "time_total": 0.1}, exit_code=7)
        self.assertIsNone(result["recommended_route"])
