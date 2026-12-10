import unittest
import diagnostic_foundation as d


class FoundationTests(unittest.TestCase):
    def test_rank_dependencies_before_latency(self):
        rows = [{'name':'proxy','eligible':True,'median_seconds':0.1,'configured_proxy':'https://proxy.example:443'},
                {'name':'direct','eligible':True,'median_seconds':0.2},
                {'name':'failed','eligible':False,'median_seconds':0.01}]
        self.assertEqual([r['name'] for r in d.rank(rows)], ['direct','proxy'])

    def test_failure_classification(self):
        self.assertEqual(d.outcome({'curl_exit':6}), 'DESTINATION_RESOLUTION_FAILED')
        self.assertEqual(d.outcome({'curl_exit':90}), 'PUBLIC_KEY_REJECTED')
        self.assertEqual(d.outcome({'curl_exit':0,'tls_verify_result':0,'body_sha256':'a'}, 'b'), 'CONTENT_REFERENCE_MISMATCH')

    def test_proxy_not_destination_trace(self):
        paths = {'target':'https://example.com/', 'routes':[
            {'name':'direct','attempts':[{'remote':'192.0.2.1','local_ip':'192.0.2.2','verified':True}]},
            {'name':'proxy','configured_proxy':'https://proxy.example:443','attempts':[{'remote':'192.0.2.1','local_ip':'192.0.2.2','verified':True}]}]}
        result = d.summarize(paths, {'routes':{'192.0.2.1:443':[{'record':'trace'}]}}, {})
        self.assertEqual(result['routes'][0]['peer_evidence'][0]['trace_records'], [{'record':'trace'}])
        self.assertEqual(result['routes'][1]['peer_evidence'][0]['trace_records'], [])
        self.assertEqual(result['comparisons'][0]['physical_separation'], 'NOT_ESTABLISHED')
        self.assertEqual(result['comparisons'][0]['shared_observed_peers'], ['192.0.2.1'])
