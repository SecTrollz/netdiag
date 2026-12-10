import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dns_evidence import Evidence
import graph_management


class GraphManagementTests(unittest.TestCase):
    tenant = 'b37fe9b9-5866-49c0-a921-669fcba36060'
    device = 'b37fe9b9-5866-49c0-a921-669fcba36061'

    def collect(self, root):
        return graph_management.collect(Evidence(root), {'attempts': [{
            'record': 'local',
            'facts': [['device_id', self.device], ['tenant_record', self.tenant], ['AzureAdJoined', 'yes']],
        }]})

    def test_denial_does_not_prevent_intune_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'evidence'
            with patch('graph_management.access_token', return_value=('OK', 'secret-token')), patch(
                'graph_management.graph_get', side_effect=[
                    ('PERMISSION_DENIED', {}),
                    ('OK', {'value': [{'id': self.tenant, 'displayName': 'Example'}]}),
                    ('OK', {'value': [{'azureADDeviceId': self.device,
                                      'deviceActionResults': [{'actionName': 'sync', 'actionState': 'done'}]}]}),
                ],
            ) as get:
                result = self.collect(root)
            self.assertEqual(get.call_count, 3)
            row, = result['devices']
            self.assertEqual(row['organization'], 'Example')
            self.assertEqual(row['queries']['registration'], 'PERMISSION_DENIED')
            self.assertEqual(row['effective_permissions'], 'UNVERIFIED')
            self.assertEqual(row['administrative_actions'][0]['actionName'], 'sync')
            evidence = (root / result['evidence_file']).read_text()
            self.assertNotIn('secret-token', evidence)
            self.assertEqual(json.loads(evidence), result)

    def test_missing_client_does_not_make_requests(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            'os.environ', {}, clear=True
        ), patch('graph_management.oauth_post') as oauth:
            result = self.collect(Path(directory) / 'evidence')
        oauth.assert_not_called()
        self.assertEqual(result['devices'][0]['authentication'], 'APP_REGISTRATION_UNAVAILABLE')

    def test_builtin_device_sign_in_polls_without_cli(self):
        with patch.dict('os.environ', {'NETDIAG_GRAPH_CLIENT_ID': self.device}), patch(
            'graph_management.oauth_post', side_effect=[
                {'user_code': 'ABCD-EFGH', 'device_code': 'secret', 'expires_in': 60},
                {'error': 'authorization_pending'},
                {'access_token': 'token'},
            ],
        ) as oauth, patch('graph_management.time.sleep'), patch('builtins.print'):
            self.assertEqual(graph_management.access_token(self.tenant), ('OK', 'token'))
        self.assertEqual([call.args[1] for call in oauth.call_args_list], ['devicecode', 'token', 'token'])

    def test_provisioned_deployment_authenticates_without_user_interaction(self):
        with patch.dict('os.environ', {
            'NETDIAG_GRAPH_CLIENT_ID': self.device,
            'NETDIAG_GRAPH_CLIENT_SECRET': 'deployment-secret',
        }), patch('graph_management.oauth_post', return_value={'access_token': 'token'}) as oauth, patch(
            'builtins.print'
        ) as prompt:
            self.assertEqual(graph_management.access_token(self.tenant), ('OK', 'token'))
        oauth.assert_called_once()
        self.assertEqual(oauth.call_args.args[2]['grant_type'], 'client_credentials')
        prompt.assert_not_called()
