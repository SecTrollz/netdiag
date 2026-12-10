"""Batch 1: correlate observations without attributing unobserved infrastructure."""
import ipaddress
import math
from urllib.parse import urlsplit

FAILURES = {5: 'PROXY_RESOLUTION_FAILED', 6: 'DESTINATION_RESOLUTION_FAILED',
            7: 'CONNECTION_FAILED', 28: 'TIMEOUT', 35: 'TLS_HANDSHAKE_FAILED',
            51: 'CERTIFICATE_REJECTED', 60: 'CERTIFICATE_REJECTED',
            63: 'RESPONSE_LIMIT_EXCEEDED', 90: 'PUBLIC_KEY_REJECTED',
            92: 'HTTP2_STREAM_FAILED', 97: 'PROXY_HANDSHAKE_FAILED'}


def outcome(attempt, expected=None):
    if attempt.get('verified') is True:
        return 'VERIFIED'
    code = attempt.get('curl_exit')
    if code in FAILURES:
        return FAILURES[code]
    if code != 0:
        return 'EXECUTION_FAILED_OR_UNAVAILABLE'
    if attempt.get('tls_verify_result') != 0:
        return 'TLS_NOT_VERIFIED'
    if attempt.get('body_sha256') is None:
        return 'BODY_UNAVAILABLE'
    if expected and attempt['body_sha256'] != expected:
        return 'CONTENT_REFERENCE_MISMATCH'
    return 'HTTP_OR_PROXY_NOT_VERIFIED'


def rank(routes):
    eligible = [r for r in routes if r.get('eligible') is True
                and isinstance(r.get('median_seconds'), (int, float))
                and math.isfinite(r['median_seconds']) and r['median_seconds'] >= 0]
    # Same endpoint authentication requirements for every candidate. Prefer fewer
    # explicitly configured intermediaries, not an assumed physical hop count.
    return sorted(eligible, key=lambda r: (bool(r.get('configured_proxy')),
                                           r['median_seconds'], r['name']))


def summarize(paths, transport, address_evidence):
    port = urlsplit(paths.get('target', '')).port or 443
    rows = []
    for route in paths.get('routes', []):
        attempts = route.get('attempts', [])
        peers = sorted({a['remote'] for a in attempts if a.get('remote')})
        local = sorted({a['local_ip'] for a in attempts if a.get('local_ip')})
        records = []
        for peer in peers:
            try:
                ip = str(ipaddress.ip_address(peer))
            except ValueError:
                continue
            records.append({'peer': ip, 'role': 'PROXY_SOCKET_PEER' if route.get('configured_proxy') else 'SOCKET_PEER',
                            'address_evidence': address_evidence.get(ip, []),
                            'trace_records': [] if route.get('configured_proxy') else transport.get('routes', {}).get(ip+':'+str(port), []),
                            'routing_metadata': transport.get('routing', {}).get(ip)})
        rows.append({'name': route['name'], 'observed_peers': peers, 'observed_local_addresses': local,
                     'configured_proxy': route.get('configured_proxy'), 'peer_evidence': records,
                     'outcomes': [{'record': a.get('record'), 'result': outcome(a, paths.get('expected_body_sha256'))} for a in attempts],
                     'physical_separation': 'NOT_ESTABLISHED'})
    comparisons = []
    if rows:
        for row in rows[1:]:
            comparisons.append({'baseline': rows[0]['name'], 'alternative': row['name'],
                                'shared_observed_peers': sorted(set(rows[0]['observed_peers']) & set(row['observed_peers'])),
                                'shared_local_addresses': sorted(set(rows[0]['observed_local_addresses']) & set(row['observed_local_addresses'])),
                                'physical_separation': 'NOT_ESTABLISHED'})
    return {'routes': rows, 'comparisons': comparisons,
            'ranking': [r['name'] for r in rank(paths.get('routes', []))],
            'limitations': ['Socket peers and traces do not prove physical path independence.',
                            'Different outcomes do not establish a responsible party.',
                            'A configured proxy adds an explicit dependency; hidden intermediaries remain unknown.']}
