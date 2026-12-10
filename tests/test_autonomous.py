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
