import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import autonomous
import management_reference


class ManagementReferenceTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
        self.tenant = 'b37fe9b9-5866-49c0-a921-669fcba36060'
        self.device = 'b37fe9b9-5866-49c0-a921-669fcba36061'
        output = f'AzureAdJoined : YES\nTenantId : {self.tenant}\nDeviceId : {self.device}\n'
        self.management = {'attempts': [{
            'facts': [list(fact) for fact in autonomous.interpret('windows-registration', output)],
            'record': 'local',
        }]}
        self.claim = {
            'type': 'entra-device-management', 'device_id': self.device,
            'organization_id': self.tenant, 'organization': 'Example',
            'state': 'active', 'observed_at': '2026-12-10T11:00:00Z',
            'effective_permissions': ['Manage update policy'],
            'administrative_actions': ['event-123 applied update policy'],
        }

    def compare(self, *claims, valid=True):
        reference = {'record': 'export', 'signature_valid': valid, 'claims': claims}
        return management_reference.compare(self.management, reference, self.now)

    def test_active_export_and_wrong_tenant(self):
        wrong_tenant = dict(self.claim, organization_id=self.device)
        result = self.compare(self.claim, wrong_tenant)
        row, = result['relationships']
        self.assertEqual(row['lifecycle'], 'SIGNED_ACTIVE')
        self.assertEqual(row['effective_permissions'], ['Manage update policy'])
        self.assertEqual(row['local_records'], ['local'])
        self.assertEqual(result['sources'][1]['status'], 'DEVICE_NOT_BOUND')

    def test_ended_snapshot_supersedes_active_permissions(self):
        ended = dict(self.claim, state='ended', observed_at='2026-12-10T11:30:00Z')
        earlier, later = self.compare(self.claim, ended)['relationships']
        self.assertEqual(earlier['lifecycle'], 'SIGNED_PAST_OBSERVATION')
        self.assertIsNone(earlier['effective_permissions'])
        self.assertEqual(later['lifecycle'], 'SIGNED_HISTORICAL')
        self.assertEqual(later['administrative_actions'], self.claim['administrative_actions'])

    def test_stale_or_conflicting_snapshots_have_no_current_permissions(self):
        stale = dict(self.claim, observed_at='2026-12-08T11:00:00Z')
        row, = self.compare(stale)['relationships']
        self.assertIsNone(row['effective_permissions'])
        conflict = dict(self.claim, effective_permissions=['Different policy'])
        self.assertTrue(all(row['lifecycle'] == 'CONFLICTING'
                            for row in self.compare(self.claim, conflict)['relationships']))

    def test_invalid_signature_does_not_parse_claim(self):
        with patch.object(management_reference, 'identifier', side_effect=AssertionError):
            result = self.compare(self.claim, valid=False)
        self.assertEqual(result['relationships'], [])
        self.assertEqual(result['sources'][0]['status'], 'INVALID_SIGNATURE')
