"""Batch 2: protocol capability and comparative evidence, without policy changes."""
import json
import re
from execution import checkpoint


def capabilities(ev):
    rec, raw = ev.run('curl-capabilities', ['curl', '-q', '--version'], timeout=8)
    features = set()
    for line in raw.splitlines():
        if line.startswith('Features:'):
            features.update(line.split()[1:])
    help_rec, help_text = ev.run('curl-option-inventory', ['curl', '-q', '--help', 'all'], timeout=8)
    return {'record': rec['id'], 'status': rec['status'],
            'http1': rec.get('exit') == 0,
            'http2': 'HTTP2' in features, 'http3': 'HTTP3' in features,
            'ech_option_present': bool(re.search(r'(?m)^\s*--ech\b', help_text)),
            'option_record': help_rec['id'],
            'note': 'Client capability is not evidence of server support or filtering.'}


def correlate(tls, paths, caps):
    findings = []
    for row in tls.get('results', []):
        comp = row.get('sni_comparison', {})
        if comp.get('different'):
            findings.append({'code': 'SNI_BEHAVIOR_DIFFERENCE', 'ip': row['ip'],
                'records': row.get('handshakes', {}), 'attribution': 'NOT_ESTABLISHED',
                'explanations': ['Server virtual hosting', 'TLS configuration', 'Network interference']})
        trust = row.get('trust', {})
        if trust.get('local', {}).get('status') == 'VERIFIED' and trust.get('reference', {}).get('status') == 'NOT_VERIFIED':
            findings.append({'code': 'TRUST_REFERENCE_DISAGREEMENT', 'ip': row['ip'],
                'records': trust, 'attribution': 'NOT_ESTABLISHED'})
    for route in paths.get('routes', []):
        for a in route.get('attempts', []):
            if a.get('curl_exit') in (5, 35, 60, 90, 92, 97):
                findings.append({'code': 'CONNECTION_SECURITY_OR_PROTOCOL_FAILURE',
                    'route': route['name'], 'record': a.get('record'),
                    'curl_exit': a['curl_exit'], 'attribution': 'NOT_ESTABLISHED'})
    return {'capabilities': caps, 'findings': findings,
            'dpi_confirmed': False, 'transparent_proxy_confirmed': False,
            'limitations': ['Differential observations do not establish interception.',
                'No filter or proxy policy is modified.',
                'Real equipment validation requires an authorized controlled test environment.']}


def investigate(ev, tls, paths, ca=None, pin=None, expected=None):
    result = correlate(tls, paths, capabilities(ev))
    if paths.get('target'):
        result['active'] = active(ev, paths['target'], result['capabilities'], ca, pin, expected)
    checkpoint(ev.root / 'protocol-diagnostics.json', result)
    return result


def active(ev, url, caps, ca=None, pin=None, expected=None):
    """Measure protocol negotiation on the normal route; no policy changes."""
    import hashlib
    rows = []
    for name, option, supported, versions in (
            ('HTTP/1.1', '--http1.1', caps.get('http1'), {'1.1'}),
            ('HTTP/2', '--http2', caps.get('http2'), {'2', '2.0'}),
            ('HTTP/3', '--http3-only', caps.get('http3'), {'3', '3.0'})):
        row = {'protocol': name, 'status': 'CLIENT_UNSUPPORTED'}
        rows.append(row)
        if not supported:
            continue
        body = ev.root / ('protocol-%s.body'%name.replace('/', '-'))
        argv = ['curl', '-q', '--proto', '=https', '--silent', '--show-error',
                '--connect-timeout', '5', '--max-time', '12', '--max-filesize', '1048576',
                option, '--output', str(body.resolve()), '--write-out', '%{json}']
        if ca:
            argv += ['--cacert', str(ca.resolve())]
        if pin:
            argv += ['--pinnedpubkey', pin]
        rec, raw = ev.run('protocol-'+name.replace('/', '-'), argv+[url], timeout=15)
        try:
            meta = json.loads(raw)
            if not isinstance(meta, dict):
                meta = {}
        except ValueError:
            meta = {}
        digest = hashlib.sha256(body.read_bytes()).hexdigest() if body.is_file() else None
        authenticated = rec.get('exit') == 0 and meta.get('ssl_verify_result') == 0
        complete = authenticated and isinstance(meta.get('http_code'), int) and 200 <= meta['http_code'] < 300 and digest is not None and (expected is None or digest == expected)
        version = str(meta.get('http_version'))
        row.update(record=rec['id'], negotiated=version, authenticated=authenticated,
                   content_verified=complete, body_sha256=digest, curl_exit=rec.get('exit'),
                   status='VERIFIED' if complete and version in versions else
                   'NEGOTIATED_OTHER' if complete else 'NOT_VERIFIED')
    return rows
