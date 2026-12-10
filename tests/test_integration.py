"""Offline integration against a real, locally controlled TLS endpoint."""
import hashlib
import http.server
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

import dns_evidence
import path_ownership
import verified_path
import investigation


@unittest.skipUnless(shutil.which('curl') and shutil.which('openssl'),
                     'curl and openssl required')
class LocalTLS(unittest.TestCase):
    def test_authenticated_connection_and_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, cert = root/'key.pem', root/'cert.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048',
                '-nodes','-days','1','-subj','/CN=localhost','-addext',
                'subjectAltName=DNS:localhost,DNS:netdiag-fixture.invalid','-keyout',str(key),'-out',str(cert)],
                check=True, capture_output=True)
            body = b'netdiag controlled fixture\n'
            class Handler(http.server.BaseHTTPRequestHandler):
                protocol_version = 'HTTP/1.1'
                def do_GET(self):
                    self.send_response(200)
                    self.send_header('Content-Length',str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                def log_message(self,*args):
                    pass
            class Server(http.server.ThreadingHTTPServer):
                def handle_error(self,request,client_address):
                    import sys
                    if not isinstance(sys.exc_info()[1],(BrokenPipeError,ConnectionResetError)):
                        super().handle_error(request,client_address)
            server=Server(('127.0.0.1',0),Handler)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert,key)
            def require_sni(sock, name, ctx):
                if name not in ('localhost','netdiag-fixture.invalid'):
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                return None
            context.set_servername_callback(require_sni)
            server.socket=context.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                public=subprocess.check_output(['openssl','x509','-in',str(cert),'-pubkey','-noout'])
                der=subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=public)
                import base64
                pin='sha256//'+base64.b64encode(hashlib.sha256(der).digest()).decode('ascii')
                url='https://localhost:%d/'%server.server_port
                expected=hashlib.sha256(body).hexdigest()
                for name,ca,pub,digest,success in (
                    ('valid',cert,pin,expected,True),
                    ('bad-pin',cert,'sha256//'+'A'*43+'=',expected,False),
                    ('bad-body',cert,pin,'0'*64,False),
                    ('untrusted',None,pin,expected,False)):
                    with self.subTest(case=name):
                        ev=dns_evidence.Evidence(root/name)
                        result=verified_path.recover(ev,url,['127.0.0.1'],ca,pub,digest,[],2)
                        ev.seal('COLLECTED')
                        self.assertEqual(bool(result['recommended_route']),success)
                        self.assertEqual(dns_evidence.verify(ev.root),[])
                        if success:
                            self.assertEqual(len(result['routes']),2)
                            self.assertTrue(all(r['eligible'] for r in result['routes']))
                            ownership=path_ownership.collect(dns_evidence.Evidence(root/'ownership'),
                                                             'Operator',result)
                            self.assertEqual(len(ownership['paths']),2)
                            self.assertTrue(all(r['ownership']=='NOT_ESTABLISHED' for r in ownership['paths']))
                ev=dns_evidence.Evidence(root/'dns-failure')
                failed_url='https://netdiag-fixture.invalid:%d/'%server.server_port
                recovery=verified_path.recover(ev,failed_url,['127.0.0.1'],cert,pin,expected,[],2)
                self.assertFalse(recovery['baseline_eligible'])
                self.assertEqual(recovery['recommended_route'],'direct-pinned-127.0.0.1')
                ev.seal('COLLECTED')
                self.assertEqual(dns_evidence.verify(ev.root),[])
                # Exercise the complete orchestration with real local transport,
                # TLS and HTTPS. Replace only the external/OS-specific probes.
                output=root/'full-investigation'
                args=SimpleNamespace(url=url,output=output,ip=['127.0.0.1'],
                    trust_anchor=None,ca_bundle=cert,operator=None,spki_pin=pin,
                    body_sha256=expected,authorized_proxy=[],routing_lookup=False,
                    external_measurements=None,pac=None,pac_result=None,pac_sha256=None,
                    test_proxies=False,adb_serial=None,extended_readonly=False)
                def dns_fixture(evidence, host, anchor):
                    dns_evidence.checkpoint(evidence.root/'dns-summary.json',{
                        'destination_candidates':[], 'local_validation':{'status':'FIXTURE'}})
                with ExitStack() as stack:
                    for obj,attr,value in (
                        (investigation.execution,'capabilities',{}),
                        (investigation.execution,'dependency_inventory',{}),
                        (investigation,'controls',{}),
                        (investigation,'resolve',{'addresses':['127.0.0.1']}),
                        (investigation.transport,'trace',[]),
                        (investigation.proxy,'android',{}),
                        (path_ownership,'probes',[]),
                        (dns_evidence,'reverse_evidence',{'addresses':[],'status':'FIXTURE'})):
                        stack.enter_context(patch.object(obj,attr,return_value=value))
                    stack.enter_context(patch.object(dns_evidence,'investigate',side_effect=dns_fixture))
                    stack.enter_context(redirect_stdout(StringIO()))
                    code=investigation.investigate(args)
                self.assertEqual(code,0)
                report=json.loads((output/'final-report.json').read_text())
                self.assertEqual(report['operator'],'Local operator')
                self.assertEqual(report['protocol_diagnostics']['active'][0]['status'],'VERIFIED')
                self.assertEqual(report['content_comparison']['status'],'MATCH')
                self.assertTrue((output/'summary.txt').is_file())
                self.assertIsNotNone(report['recommendation'])
                self.assertTrue(report['tls_evidence']['results'][0]['sni_comparison']['different'])
                self.assertIn('SNI_BEHAVIOR_DIFFERENCE',[f['code'] for f in report['findings']])
                self.assertEqual(report['tls_evidence']['results'][0]['trust']['reference']['status'],'VERIFIED')
                self.assertEqual(dns_evidence.verify(output),[])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


class EvidenceIntegration(unittest.TestCase):
    def test_reverse_dns_validation_transcript(self):
        class Stub:
            def __init__(self,root):
                self.root=root
            def run(self,label,argv,timeout=25):
                return {'id':label,'status':'OK','exit':0}, '; fully validated\n'
        with tempfile.TemporaryDirectory() as d, patch.object(dns_evidence.shutil,'which',return_value='/usr/bin/delv'):
            report=dns_evidence.reverse_evidence(Stub(Path(d)),['192.0.2.1','2001:db8::1'])
            self.assertEqual(report['addresses'][0]['name'],'1.2.0.192.in-addr.arpa.')
            self.assertEqual(report['addresses'][0]['validation'],'FULLY_VALIDATED')
            self.assertTrue(report['addresses'][1]['name'].endswith('ip6.arpa.'))

    def test_dns_answer_section_and_cname(self):
        raw=""";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
;; ANSWER SECTION:
example.com. 60 IN CNAME target.example.net.
target.example.net. 60 IN A 8.8.8.8
unrelated.example.net. 60 IN A 1.1.1.1
;; ADDITIONAL SECTION:
target.example.net. 60 IN A 9.9.9.9
"""
        self.assertEqual(dns_evidence.answer_addresses(raw,'example.com.','A'),['8.8.8.8'])
        self.assertEqual(dns_evidence.answer_addresses(raw.replace('NOERROR','SERVFAIL'),'example.com.','A'),[])

    def test_management_fallback_and_attribution(self):
        tenant='12345678-1234-1234-1234-123456789abc'
        self.assertEqual(path_ownership.identities('windows-registration','TenantId : '+tenant)[0]['organization_id'],tenant)
        self.assertEqual(path_ownership.identities('windows-tenant-registry',
            r'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo'+chr(92)+tenant)[0]['organization_id'],tenant)
        self.assertEqual(path_ownership.identities('android-owners','TenantId : '+tenant),[])
        rows=path_ownership.observations('android-owners','admin=com.example.dpc/.AdminReceiver')
        self.assertEqual(rows[0]['kind'],'OWNER_COMPONENT')
        self.assertEqual(path_ownership.observations('apple-enrollment','MDM enrollment: Yes')[0]['value'],'Yes')

    def test_final_report_without_path(self):
        with tempfile.TemporaryDirectory() as d:
            ev=dns_evidence.Evidence(Path(d)/'evidence')
            investigation.write_report(ev,{'target':'https://example.com/','stages':{}})
            report=json.loads((ev.root/'final-report.json').read_text())
            self.assertIsNone(report['recommendation'])
            self.assertEqual(report['physical_separation'],'NOT_ESTABLISHED')

    def test_all_python_sources_ascii(self):
        root=Path(__file__).resolve().parents[1]
        for file in root.rglob('*.py'):
            text=file.read_bytes()
            self.assertTrue(text.isascii(),str(file))
            compile(text,str(file),'exec')
