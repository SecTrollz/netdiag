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
    lines = ['NetDiag investigation', 'Result: '+report['explanation']]
    if report['target']:
        lines += ['Destination: '+report['target'], 'Physical separation: NOT_ESTABLISHED',
                  '', 'Path evidence:']
        for row in report.get('path_inventory', []):
            lines.append('%s: %s/%s verified; ownership %s; permission %s' %
                         (row['label'], row['verified_attempts'], row['total_attempts'],
                          row['ownership'], row['policy_permission']))
    management = report.get('autonomous_management', {})
    if management:
        lines += ['', 'Local management: '+management['local_management'], management['scope']]
        for relationship in management.get('relationships', []):
            label = relationship['organization'] or relationship['identifier'] or relationship['kind']
            lines.append('%s (%s): %s; role %s; effective permissions %s; administrative actions %s; evidence %s' %
                         (label, relationship['kind'], relationship['lifecycle'],
                          relationship['reported_role'] or 'UNVERIFIED', relationship['effective_permissions'],
                          relationship['administrative_actions'], ', '.join(relationship['records'])))
        for row in management['attempts']:
            lines.append('%s: %s; evidence %s' % (row['method'], row['status'], row['record']))
        lines += management['missing_evidence']
    graph = report.get('graph_management', {})
    if graph:
        lines += ['', 'Microsoft Graph collection', graph['status'],
                  'Evidence file ' + graph['evidence_file']]
        for row in graph['devices']:
            label = row.get('organization') or row['tenant_id']
            lines.append('%s: authentication %s; registration %s; management %s' %
                         (label, row['authentication'], row['registration'], row['management']))
            if isinstance(row['administrative_actions'], list):
                for action in row['administrative_actions']:
                    lines.append('Intune action %s (%s)' %
                                 (action.get('actionName', 'unknown'), action.get('actionState', 'unknown')))
            history = row.get('relationship_history', {})
            if history:
                lines.append('Relationship history: ' + history['status'])
                for event in history.get('events', []):
                    lines.append('%s %s [%s, %s]' %
                                 (event['timestamp'], event['event'], event['source'], event['id']))
            authority = row.get('administrator_permissions', {})
            if authority:
                lines.append('Administrator role collection: ' + authority['status'])
                for grant in authority.get('directory_grants', []):
                    lines.append('%s (assignment %s, principal %s, scope %s): %s [%s]' %
                                 (grant['role'], grant['assignment_id'], grant['principal_id'],
                                  grant['scope'], ', '.join(grant['allowed_actions']), grant['assessment']))
            for query, status in row['queries'].items():
                lines.append('%s: %s' % (query, status))
    mobile = report.get('mobile_management', {})
    if mobile:
        lines += ['', 'Apple and Android management evidence', mobile['evidence_file']]
        for row in mobile['providers']:
            label = row.get('organization') or row['provider']
            lines.append('%s: %s; query %s; local records %s' %
                         (label, row['assessment'], row['inventory_query'], ', '.join(row['local_records'])))
            if 'organization_query' in row:
                lines.append('Organization lookup: ' + row['organization_query'])
            for record in row['matches']:
                details = [f'{field}={record[field]}' for field in (
                    'inventory_status', 'added_at', 'released_at', 'appliedState',
                    'detail_query', 'assigned_service_query', 'lastPolicySyncTime',
                    'enrollmentTime', 'lastStatusReportTime',
                ) if record.get(field) is not None]
                lines.append('%s %s' % (record.get('id') or record.get('name') or 'Inventory record',
                                         ', '.join(details)))
                if record.get('assigned_service'):
                    service = record['assigned_service']
                    lines.append('Assigned management service %s (%s)' % (service['name'], service['id']))
                for previous in record.get('previous_enrollments', []):
                    lines.append('Previous enrollment %s: %s; enrollment time %s' %
                                 (previous['name'], previous['query'], previous.get('enrollmentTime') or 'unavailable'))
                if isinstance(record.get('previousDeviceNames'), list) and record['previousDeviceNames']:
                    lines.append('Previous Android device records: ' + ', '.join(
                        name for name in record['previousDeviceNames'] if isinstance(name, str)
                    ))
    comparison = report.get('management_reference', {})
    if comparison.get('sources'):
        lines += ['', 'Management export evidence']
        for row in comparison['sources']:
            lines.append('%s claim %s: %s' % (row['record'], row.get('claim_index', '-'), row['status']))
        for row in comparison['relationships']:
            lines.append('%s (%s): %s at %s; evidence %s claim %d and %s' %
                         (row['organization'], row['organization_id'], row['lifecycle'], row['observed_at'],
                          row['reference_record'], row['claim_index'], ', '.join(row['local_records'])))
            permissions = row['effective_permissions']
            lines.append('Effective permissions: ' + ('UNVERIFIED' if permissions is None else ', '.join(permissions) or 'none reported'))
            lines.append('Recorded administrative actions: ' + (', '.join(row['administrative_actions']) or 'none reported'))
    if report.get('protocol_diagnostics', {}).get('active'):
        lines += ['', 'Protocol observations:']
    for row in report.get('protocol_diagnostics', {}).get('active', []):
        lines.append('%s: %s; negotiated %s; evidence %s' %
                     (row['protocol'], row['status'], row.get('negotiated'), row.get('record')))
    lines += ['', 'Full evidence: final-report.json and index.json']
    return '\n'.join(lines)+'\n'
