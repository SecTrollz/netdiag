import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
import autonomous

class AutonomousTests(unittest.TestCase):
    def test_fallback_and_resume(self):
        with tempfile.TemporaryDirectory() as directory:
            calls=[]
            def run(label, argv, timeout):
                calls.append(label)
                if label.endswith('android-owners'):
                    return {'id':'a','status':'DENIED'}, 'Permission denied'
                return {'id':'b','status':'OK'}, 'User 0: admin=com.example/.Admin,DeviceOwner'
            ev=SimpleNamespace(root=Path(directory),run=run)
            methods=[('android-owners',['dpm']),('android-owner-fallback',['cmd'])]
            result=autonomous.investigate(ev,methods)
            self.assertEqual(result['local_management'],'REPORTED_ACTIVE')
            self.assertEqual(result['positive_records'],['b'])
            self.assertEqual(autonomous.investigate(ev,methods),result)
            self.assertEqual(len(calls),2)
    def test_no_false_negative(self):
        with tempfile.TemporaryDirectory() as directory:
            ev=SimpleNamespace(root=Path(directory),run=lambda *a,**k:({'id':'a','status':'OK'}, ''))
            self.assertEqual(autonomous.investigate(ev,[('android-owners',['dpm'])])['local_management'],'PRESENTLY_UNVERIFIABLE')
    def test_explicit_negative(self):
        self.assertEqual(autonomous.interpret('android-owners','0 owners:'), [('local_owner_absent','reported')])

    def test_current_join_and_registry_record_have_distinct_lifecycle(self):
        tenant = 'b37fe9b9-5866-49c0-a921-669fcba36060'
        output = f'AzureAdJoined : YES\nTenantId : {tenant}\nTenantName : Example Organization\n'
        facts = [list(fact) for fact in autonomous.interpret('windows-registration', output)]
        reported, registry = autonomous.assess_relationships([
            {'method': 'windows-registration', 'record': 'join', 'facts': facts},
            {'method': 'windows-tenant-registry', 'record': 'registry', 'facts': [['tenant_record', tenant]]},
        ])
        self.assertEqual(reported['organization'], 'Example Organization')
        self.assertEqual(reported['lifecycle'], 'REPORTED_ACTIVE')
        self.assertEqual(reported['records'], ['join'])
        self.assertEqual(reported['effective_permissions'], 'UNVERIFIED')
        self.assertEqual(registry['lifecycle'], 'CURRENT_OR_HISTORICAL_UNKNOWN')

    def test_android_owner_component_does_not_supply_organization(self):
        rows = [{'method': 'android-owners', 'record': 'owner',
                 'facts': [['local_owner', 'com.example/.Admin']]}]
        relationship, = autonomous.assess_relationships(rows)
        self.assertIsNone(relationship['organization'])
        self.assertEqual(relationship['lifecycle'], 'REPORTED_ACTIVE')
        self.assertEqual(relationship['administrative_actions'], 'UNVERIFIED')
