import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dns_evidence
import integrated_evidence as ie
import protocol_diagnostics as pd


class IntegratedEvidenceTests(unittest.TestCase):
    def test_content_comparison(self):
        def route(name, digest, verified=True):
            return {'name': name, 'attempts': [{'verified': verified, 'body_sha256': digest}]}
        self.assertEqual(ie.compare_content({'routes': [route('a','x'),route('b','x')]})['status'],'MATCH')
        self.assertEqual(ie.compare_content({'routes': [route('a','x'),route('b','y')]})['status'],'DIFFERENT')
        self.assertEqual(ie.compare_content({'routes': [route('a','x'),route('b','y',False)]})['status'],'INSUFFICIENT')

    def test_protocol_fallback_and_content_mismatch(self):
        class Stub:
            def __init__(self, root):
                self.root = root
            def run(self, label, argv, timeout=15):
                Path(argv[argv.index('--output')+1]).write_bytes(b'fixture')
                return {'id':label,'exit':0}, json.dumps({'ssl_verify_result':0,'http_code':200,'http_version':'1.1'})
        with tempfile.TemporaryDirectory() as folder:
            ev = Stub(Path(folder))
            caps = {'http1':True,'http2':True,'http3':False}
            result = pd.active(ev,'https://example.com/',caps)
            self.assertEqual([r['status'] for r in result],['VERIFIED','NEGOTIATED_OTHER','CLIENT_UNSUPPORTED'])
            self.assertEqual(pd.active(ev,'https://example.com/',caps,expected='0'*64)[0]['status'],'NOT_VERIFIED')

    @unittest.skipUnless(shutil.which('openssl'),'OpenSSL required')
    def test_signed_reference_tamper(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            key, pub, doc, sig = [root/n for n in ('key.pem','pub.pem','doc.json','doc.sig')]
            def run(*args):
                subprocess.run(['openssl',*map(str,args)],check=True,capture_output=True)
            run('genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',key)
            run('pkey','-in',key,'-pubout','-out',pub)
            claim={'platform':'microsoft','organization_id':'fixture'}
            doc.write_text(json.dumps({'claims':[claim]}))
            run('dgst','-sha256','-sign',key,'-out',sig,doc)
            ev=dns_evidence.Evidence(root/'valid')
            result=ie.signed_reference(ev,doc,sig,pub)
            self.assertTrue(result['signature_valid'])
            self.assertTrue(ie.identity_comparison({'identities':[claim]},result)['identities'][0]['signed_reference_match'])
            doc.write_text('{"claims": []}')
            result=ie.signed_reference(dns_evidence.Evidence(root/'tampered'),doc,sig,pub)
            self.assertFalse(result['signature_valid'])
            self.assertEqual(result['claims'],[])

    def test_route_permission_failure(self):
        class Stub:
            def run(self,label,argv,timeout=8):
                return {'id':label,'status':'FAILED','exit':1}, 'permission denied'
        with patch.object(ie,'route_source',return_value={'status':'OK','source':'127.0.0.1'}):
            result=ie.route_observations(Stub(),['127.0.0.1'])
        self.assertIsNone(result['routes'][0]['kernel_route'])
        self.assertEqual(result['physical_separation'],'NOT_ESTABLISHED')
