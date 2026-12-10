import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import autonomous
from dns_evidence import Evidence
import mobile_management


class MobileManagementTests(unittest.TestCase):
    def test_local_serial_parsing_rejects_placeholders(self):
        self.assertEqual(autonomous.interpret('apple-device-serial',
                                             '"IOPlatformSerialNumber" = "ABCD1234"'),
                         [('device_serial', 'ABCD1234')])
        self.assertEqual(autonomous.interpret('android-device-serial', 'unknown\n'), [])

    def test_apple_filters_by_serial_and_rejects_foreign_continuation(self):
        with patch('mobile_management.read', return_value=('OK', {
            'data': [
                {'id': 'matched', 'attributes': {'serialNumber': 'ABCD1234', 'status': 'RELEASED'}},
                {'id': 'unrelated', 'attributes': {'serialNumber': 'OTHER123'}},
            ],
            'links': {'next': 'https://example.org/v1/orgDevices'},
        })) as read:
            result = mobile_management.apple('ABCD1234', 'token')
        read.assert_called_once()
        self.assertEqual(result['inventory_query'], 'INVALID_CONTINUATION')
        self.assertEqual([item['id'] for item in result['matches']], ['matched'])

    def test_android_retries_transient_failure_and_collects_a_later_match(self):
        enterprise = 'enterprises/example'
        with patch('mobile_management.time.sleep'), patch('mobile_management.read', side_effect=[
            ('OK', {'name': enterprise, 'enterpriseDisplayName': 'Example'}),
            ('THROTTLED', {}),
            ('OK', {'nextPageToken': 'next', 'devices': [
                {'name': 'unrelated', 'hardwareInfo': {'serialNumber': 'OTHER123'}},
            ]}),
            ('OK', {'devices': [
                {'name': 'matched', 'hardwareInfo': {'serialNumber': 'ABCD1234'}, 'appliedState': 'ACTIVE'},
            ]}),
        ]) as read:
            result = mobile_management.android('ABCD1234', 'token', enterprise)
        self.assertEqual(read.call_count, 4)
        self.assertEqual(result['organization'], 'Example')
        self.assertEqual(result['matches'], [{'name': 'matched', 'appliedState': 'ACTIVE'}])

    def test_missing_authorization_is_reported_without_a_network_request(self):
        with tempfile.TemporaryDirectory() as root, patch.dict('os.environ', {}, clear=True), patch(
            'mobile_management.read'
        ) as read:
            ev = Evidence(Path(root) / 'evidence')
            result = mobile_management.collect(ev, {'attempts': [{
                'method': 'android-device-serial', 'record': 'serial',
                'facts': [['device_serial', 'ABCD1234']],
            }]})
            self.assertTrue((ev.root / result['evidence_file']).is_file())
        read.assert_not_called()
        self.assertEqual(result['providers'][0]['inventory_query'], 'DEPLOYMENT_AUTHORIZATION_UNAVAILABLE')

    def test_apple_uses_single_device_for_release_and_resolves_assigned_service(self):
        serial = 'ABCD1234'
        with patch('mobile_management.read', side_effect=[
            ('OK', {'data': [{'id': 'device-123', 'type': 'orgDevices',
                             'attributes': {'serialNumber': serial, 'status': 'ASSIGNED'}}]}),
            ('OK', {'data': {'id': 'device-123', 'type': 'orgDevices', 'attributes': {
                'serialNumber': serial, 'status': 'ASSIGNED', 'releasedFromOrgDateTime': None,
            }}}),
            ('OK', {'data': {'id': 'server-123', 'type': 'mdmServers',
                             'attributes': {'serverName': 'Example MDM', 'serverType': 'MDM'}}}),
        ]) as read:
            result = mobile_management.apple(serial, 'token')
        self.assertEqual([call.args[1] for call in read.call_args_list], [
            '/orgDevices', '/orgDevices/device-123', '/orgDevices/device-123/assignedServer',
        ])
        self.assertNotIn('releasedFromOrgDateTime', read.call_args_list[0].args[2]['fields[orgDevices]'])
        self.assertIn('releasedFromOrgDateTime', read.call_args_list[1].args[2]['fields[orgDevices]'])
        self.assertEqual(result['matches'][0]['assigned_service']['name'], 'Example MDM')

    def test_android_rechecks_previous_enrollments_only_inside_configured_enterprise(self):
        enterprise = 'enterprises/example'
        current = enterprise + '/devices/current'
        previous = enterprise + '/devices/previous'
        serial = 'ABCD1234'
        with patch('mobile_management.read', side_effect=[
            ('OK', {'name': enterprise}),
            ('OK', {'devices': [{'name': current, 'hardwareInfo': {'serialNumber': serial},
                                 'previousDeviceNames': ['enterprises/other/devices/outside', previous]}]}),
            ('OK', {'name': previous, 'hardwareInfo': {'serialNumber': serial},
                    'enrollmentTime': '2025-01-01T00:00:00Z'}),
        ]) as read:
            result = mobile_management.android(serial, 'token', enterprise)
        self.assertEqual(read.call_count, 3)
        self.assertEqual(read.call_args.args[1], '/' + previous)
        self.assertEqual(result['matches'][0]['previous_enrollments'], [{
            'name': previous, 'query': 'OK', 'enrollmentTime': '2025-01-01T00:00:00Z',
        }])
