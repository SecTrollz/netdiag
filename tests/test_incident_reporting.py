import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from dns_evidence import Evidence
from execution import checkpoint
import incident_reporting
import investigation


class IncidentReportingTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        evidence = Evidence(self.root / "evidence")
        checkpoint(evidence.root / "final-report.json", {
            "target": "https://private.example/",
            "autonomous_management": {"local_management": "REPORTED_ACTIVE"},
            "management_identities": [{"organization_id": "private-tenant-identifier"}],
        })
        evidence.seal("COLLECTED")
        self.evidence = evidence.root
        self.ledger = self.root / "private" / "ledger.sqlite3"

    def intake(self, answers, *archives):
        args = ["investigation.py", "--report-incident-from", str(self.evidence),
                "--incident-ledger", str(self.ledger)]
        for archive in archives:
            args.extend(["--incident-archive-dir", str(archive)])
        with patch("sys.argv", args), patch("builtins.input", side_effect=answers), redirect_stdout(io.StringIO()):
            return investigation.main()

    def test_public_mirrors_and_private_withdrawal_draft_are_separate(self):
        archive_a, archive_b = self.root / "mirror-a", self.root / "mirror-b"
        answers = ["gift", "yes", "no", "unsure", "no", "no", "yes", "yes", "yes"]
        self.assertEqual(self.intake(answers, archive_a, archive_b), 0)
        case, = incident_reporting.list_notices(self.ledger)
        public_a, = archive_a.glob("*.json")
        public_b, = archive_b.glob("*.json")
        self.assertEqual(public_a.read_bytes(), public_b.read_bytes())
        self.assertEqual(json.loads(public_a.read_text()), case)
        self.assertEqual(case["legal_determination"], "not_assessed")
        with closing(sqlite3.connect(self.ledger)) as db:
            row = json.loads(db.execute("SELECT intake FROM incidents").fetchone()[0])
        self.assertNotIn("attestation", row)
        self.assertNotIn("evidence_manifest_sha256", row)
        for private_value in ("private.example", "private-tenant-identifier", "sha256", "texas"):
            self.assertNotIn(private_value, public_a.read_text().lower())

        case_dir = self.evidence.parent / ("netdiag-incident-" + case["case_id"])
        private = json.loads((case_dir / "private-record.json").read_text())
        self.assertEqual(private["attestation"]["gift_transferred_in_texas"], "yes")
        self.assertEqual(private["attestation"]["written_agreement_at_gift_transfer"], "no")
        draft = json.loads((case_dir / "withdrawal-draft.json").read_text())
        self.assertIn("To the extent you rely on my consent", draft["body"])

    def test_declined_archive_and_repeat_do_not_duplicate_case(self):
        answers = ["purchase", "no", "no", "no", "no", "no"]
        self.assertEqual(self.intake(answers, self.root / "mirror"), 0)
        self.assertEqual(self.intake(answers, self.root / "mirror"), 0)
        case, = incident_reporting.list_notices(self.ledger)
        case_dir = self.evidence.parent / ("netdiag-incident-" + case["case_id"])
        self.assertFalse((self.root / "mirror").exists())
        self.assertFalse((case_dir / "public-record.json").exists())
        self.assertFalse((case_dir / "withdrawal-draft.json").exists())

    def test_nonowner_and_authorized_management_create_no_intake(self):
        self.assertEqual(self.intake(["neither"]), 0)
        self.assertEqual(self.intake(["purchase", "yes", "yes", "no"]), 0)
        self.assertFalse(self.ledger.exists())

    def test_changed_report_is_rejected_before_attestation(self):
        (self.evidence / "final-report.json").write_text("{}")
        with patch("builtins.input") as ask:
            with self.assertRaisesRegex(ValueError, "failed|did not pass"):
                incident_reporting.run(self.evidence, self.ledger)
        ask.assert_not_called()
        self.assertFalse(self.ledger.exists())

    def test_maintainer_watch_delivers_each_notice_once(self):
        answers = ["purchase", "no", "no", "no", "no", "no"]
        self.assertEqual(self.intake(answers), 0)
        output = io.StringIO()
        with redirect_stdout(output), patch("incident_reporting.time.sleep", side_effect=[None, KeyboardInterrupt]):
            with self.assertRaises(KeyboardInterrupt):
                incident_reporting.watch_notices(self.ledger)
        notices = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(notices, incident_reporting.list_notices(self.ledger))
