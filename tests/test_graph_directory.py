import unittest
from unittest.mock import Mock

import graph_directory


class GraphDirectoryTests(unittest.TestCase):
    object_id = 'b37fe9b9-5866-49c0-a921-669fcba36061'
    unit_id = 'b37fe9b9-5866-49c0-a921-669fcba36062'

    def test_history_checks_target_and_keeps_local_timestamps(self):
        get = Mock(return_value=('OK', {'value': [
            {'id': 'match', 'activityDisplayName': 'Update device', 'result': 'success',
             'activityDateTime': '2026-12-01T00:00:00Z', 'targetResources': [{'id': self.object_id}]},
            {'id': 'unrelated', 'targetResources': [{'id': self.unit_id}]},
        ]}))
        history = graph_directory.history(get, 'token', self.object_id, {}, [
            {'id': 'intune', 'enrolledDateTime': '2026-11-30T00:00:00Z'},
        ])
        self.assertEqual([event['id'] for event in history['events']], ['intune', 'match'])
        self.assertIn(self.object_id, get.call_args.args[1]['$filter'])

    def test_continuations_stay_on_same_graph_endpoint(self):
        get = Mock(return_value=('OK', {'value': [{'id': 'first'}],
                                       '@odata.nextLink': 'https://example.org/v1.0/devices'}))
        self.assertEqual(graph_directory.pages(get, '/devices', {}, 'token'),
                         ('INVALID_CONTINUATION', [{'id': 'first'}]))
        get.assert_called_once()

    def test_reports_device_grants_and_conditions_from_applicable_scopes(self):
        assignment = {
            'id': 'assignment', 'principalId': 'principal', 'roleDefinitionId': 'role',
            'directoryScopeId': '/administrativeUnits/' + self.unit_id,
            'roleDefinition': {'displayName': 'Device admin', 'isEnabled': True, 'rolePermissions': [
                {'allowedResourceActions': ['microsoft.directory/devices/disable',
                                            'microsoft.directory/users/read'],
                 'condition': 'example condition'},
            ]},
        }
        get = Mock(side_effect=[
            ('OK', {'value': [{'id': self.unit_id, '@odata.type': '#microsoft.graph.administrativeUnit'}]}),
            ('PERMISSION_DENIED', {}),
            ('OK', {'value': [assignment]}),
        ])
        authority = graph_directory.permissions(get, 'token', self.object_id)
        grant, = authority['directory_grants']
        self.assertEqual(authority['status'], 'PARTIAL')
        self.assertEqual(grant['allowed_actions'], ['microsoft.directory/devices/disable'])
        self.assertEqual(grant['assessment'], 'CONDITIONAL_OR_EXCLUDED')
        self.assertEqual(grant['principal_id'], 'principal')
