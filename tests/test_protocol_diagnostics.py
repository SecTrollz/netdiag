import unittest
import protocol_diagnostics as p


class ProtocolDiagnosticsTests(unittest.TestCase):
    def test_sni_difference_not_attribution(self):
        r = p.correlate({'results': [{'ip': '127.0.0.1', 'sni_comparison': {'different': True},
                         'handshakes': {'normal': 'a', 'no-sni': 'b'}}]}, {}, {})
        self.assertEqual(r['findings'][0]['code'], 'SNI_BEHAVIOR_DIFFERENCE')
        self.assertFalse(r['dpi_confirmed'])

    def test_reference_disagreement(self):
        r = p.correlate({'results': [{'ip': '127.0.0.1', 'trust': {
            'local': {'status': 'VERIFIED'}, 'reference': {'status': 'NOT_VERIFIED'}}}]}, {}, {})
        self.assertEqual(r['findings'][0]['code'], 'TRUST_REFERENCE_DISAGREEMENT')
        self.assertFalse(r['transparent_proxy_confirmed'])

    def test_protocol_failure_preserves_record(self):
        r = p.correlate({}, {'routes': [{'name': 'direct', 'attempts': [
            {'curl_exit': 92, 'record': 'test-record'}]}]}, {})
        self.assertEqual(r['findings'][0]['record'], 'test-record')
        self.assertEqual(r['findings'][0]['attribution'], 'NOT_ESTABLISHED')
