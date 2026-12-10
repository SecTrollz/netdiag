"""Additional read-only observations and signed evidence import."""
import hashlib
import json
import os
import platform
from pathlib import Path
from urllib.parse import urlsplit
from execution import checkpoint, route_source


def route_observations(ev, ips):
    system = platform.system()
    rows = []
    for i, ip in enumerate(ips):
        if system == 'Windows':
            argv = ['powershell.exe', '-NoProfile', '-Command',
                    'Find-NetRoute -RemoteIPAddress '+ip+' | ConvertTo-Json -Depth 4']
        elif system == 'Darwin':
            argv = ['route', '-n', 'get', *(['-inet6'] if ':' in ip else []), ip]
        else:
            argv = ['ip', *(['-6'] if ':' in ip else []), 'route', 'get', ip]
        rec, raw = ev.run('kernel-route-%d'%i, argv, timeout=8)
        rows.append({'ip': ip, 'record': rec['id'], 'status': rec['status'],
                     'source_selection': route_source(ip), 'kernel_route': raw if rec.get('exit') == 0 else None})
    return {'routes': rows, 'physical_separation': 'NOT_ESTABLISHED'}


def compare_content(paths):
    rows = []
    for route in paths.get('routes', []):
        hashes = sorted({a['body_sha256'] for a in route.get('attempts', [])
                         if a.get('verified') and a.get('body_sha256')})
        rows.append({'route': route['name'], 'hashes': hashes})
    hashes = {h for r in rows for h in r['hashes']}
    return {'routes': rows, 'status': 'DIFFERENT' if len(hashes)>1 else
            'MATCH' if len(hashes)==1 and sum(bool(r['hashes']) for r in rows)>1 else 'INSUFFICIENT',
            'note': 'Dynamic responses can legitimately differ. Independence and modification are not inferred.'}


def signed_reference(ev, document, signature, key):
    """Authenticate an operator-selected evidence source, not its real-world claims."""
    inputs = [Path(p) for p in (document, signature, key)]
    if any(p.stat().st_size > 1048576 for p in inputs):
        raise ValueError('Reference input exceeds size limit')
    copies = []
    for p, name in zip(inputs, ('reference.json', 'reference.sig', 'reference-public.pem')):
        dest = ev.root / name
        dest.write_bytes(p.read_bytes())
        copies.append(dest)
    rec, _ = ev.run('reference-signature', ['openssl', 'dgst', '-sha256', '-verify',
        str(copies[2].resolve()), '-signature', str(copies[1].resolve()), str(copies[0].resolve())], timeout=10)
    result = {'record': rec['id'], 'signature_valid': rec.get('exit') == 0,
              'key_sha256': hashlib.sha256(copies[2].read_bytes()).hexdigest(),
              'provenance': 'OPERATOR_SELECTED_KEY', 'claims': []}
    if result['signature_valid']:
        data = json.loads(copies[0].read_text(encoding='utf-8'))
        if not isinstance(data, dict) or not isinstance(data.get('claims'), list):
            raise ValueError('Reference must contain a claims list')
        result['claims'] = data['claims']
    return result


def identity_comparison(ownership, reference):
    trusted = reference.get('claims', []) if reference.get('signature_valid') else []
    rows = []
    for item in ownership.get('identities', []):
        match = any(isinstance(c, dict) and c.get('platform') == item.get('platform') and
                    c.get('organization_id') == item.get('organization_id') for c in trusted)
        rows.append(dict(item, signed_reference_match=match))
    return {'identities': rows, 'note': 'Signed claims establish source authentication only; portal authority and ownership require separate evidence.'}


def platform_report(ev):
    return {'system': platform.system(), 'release': platform.release(),
            'android_environment': bool(os.environ.get('ANDROID_ROOT')),
            'uid': os.getuid() if hasattr(os, 'getuid') else None,
            'scope': 'Current execution environment only'}


def render_report(report):
    lines = ['NetDiag investigation', 'Destination: '+report['target'],
             'Result: '+report['explanation'], 'Physical separation: NOT_ESTABLISHED',
             'Management identity and permission are not inferred from connectivity.', '', 'Path evidence:']
    for row in report.get('path_inventory', []):
        lines.append('%s: %s/%s verified; ownership %s; permission %s' %
                     (row['label'], row['verified_attempts'], row['total_attempts'],
                      row['ownership'], row['policy_permission']))
    management = report.get('autonomous_management', {})
    if management:
        lines += ['', 'Local management: '+management['local_management'], management['scope']]
        for row in management['attempts']:
            lines.append('%s: %s; evidence %s' % (row['method'], row['status'], row['record']))
        lines += management['missing_evidence']
    lines += ['', 'Protocol observations:']
    for row in report.get('protocol_diagnostics', {}).get('active', []):
        lines.append('%s: %s; negotiated %s; evidence %s' %
                     (row['protocol'], row['status'], row.get('negotiated'), row.get('record')))
    lines += ['', 'Full evidence: final-report.json and index.json',
              'A verified TLS connection does not establish physical routing independence.']
    return '\n'.join(lines)+'\n'
