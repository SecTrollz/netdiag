"""Persistent, bounded read-only investigation of local management evidence."""
import hashlib
import json
import os
import platform
import re
import sqlite3
import path_ownership


def registry(system, android):
    methods = path_ownership.probes(system, android)
    if android:
        methods += [('android-policy', ['dumpsys', 'device_policy']),
                    ('android-device-serial', ['getprop', 'ro.serialno'])]
    elif system == 'Darwin':
        methods += [('apple-enrollment-profiles', ['profiles', 'list', '-type', 'configuration']),
                    ('apple-device-serial', ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'])]
    elif system == 'Windows':
        methods += [('windows-mdm-enrollments', ['reg', 'query', r'HKLM\SOFTWARE\Microsoft\Enrollments'])]
    return methods


def interpret(label, raw):
    facts = []
    if label in ('apple-device-serial', 'android-device-serial'):
        lines = re.findall(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', raw) if label.startswith('apple') else [raw.strip()]
        for value in lines:
            if re.fullmatch(r'[A-Za-z0-9-]{4,64}', value) and value.lower() not in (
                'unknown', 'null', 'none', '00000000'
            ):
                facts.append(('device_serial', value))
    elif label in ('android-owners', 'android-owner-fallback'):
        for line in raw.splitlines():
            if re.search(r'\b(DeviceOwner|ProfileOwner|Device Owner|Profile Owner)\b', line, re.I):
                for value in path_ownership.observations(label, line):
                    facts.append(('local_owner', value['value']))
        if re.search(r'(?im)^\s*(?:0 owners?:?|no owners?\.?|no device or profile owners?\.?)\s*$', raw):
            facts.append(('local_owner_absent', 'reported'))
    elif label.startswith('apple-enrollment'):
        for observation in path_ownership.observations(label, raw):
            if observation['kind'].lower().replace(' ', '') == 'organizationname' and observation['value']:
                facts.append(('organization_name', observation['value']))
        match = re.search(r'(?im)^\s*MDM enrollment\s*:\s*(Yes|No)\b', raw)
        if match:
            facts.append(('local_mdm', match.group(1).lower()))
    elif label.startswith('windows-'):
        for item in path_ownership.identities(label, raw):
            facts.append(('tenant_record', item['organization_id']))
        if label == 'windows-registration':
            name = re.search(r'(?im)^[ 	]*TenantName[ 	]*:[ 	]*(\S[^\r\n]*)$', raw)
            if name:
                facts.append(('organization_name', name.group(1).strip()))
            for device_id in sorted(set(re.findall(
                r'(?im)^[ 	]*DeviceId[ 	]*:[ 	]*(' + path_ownership.UUID + r')[ 	]*$', raw
            ))):
                facts.append(('device_id', device_id.lower()))
            for key in ('AzureAdJoined', 'WorkplaceJoined', 'DomainJoined'):
                match = re.search(r'(?im)^\s*'+key+r'\s*:\s*(YES|NO)\s*$', raw)
                if match:
                    facts.append((key, match.group(1).lower()))
    return facts


def assess_relationships(rows):
    """Bind a current relationship to the records that establish it."""
    relationships = {}
    for row in rows:
        facts = row['facts']
        names = {value for key, value in facts if key == 'organization_name'}
        name = next(iter(names)) if len(names) == 1 else None
        tenants = {value for key, value in facts if key == 'tenant_record'}
        candidates = []
        for tenant in sorted(tenants):
            joined = len(tenants) == 1 and ['AzureAdJoined', 'yes'] in facts
            candidates.append(('Microsoft Entra tenant', tenant, name if len(tenants) == 1 else None,
                               'REPORTED_ACTIVE' if joined else 'CURRENT_OR_HISTORICAL_UNKNOWN',
                               'Device join reported' if joined else None))
        for key, value in facts:
            if key == 'local_owner':
                candidates.append(('Android management component', value, None, 'REPORTED_ACTIVE',
                                   'Device or profile owner role reported'))
        enrolled = ['local_mdm', 'yes'] in facts
        if enrolled or (name and row['method'].startswith('apple-enrollment')):
            candidates.append(('Apple MDM', name, name,
                               'REPORTED_ACTIVE' if enrolled else 'CURRENT_OR_HISTORICAL_UNKNOWN',
                               'MDM enrollment reported' if enrolled else None))
        for kind, identifier, organization, lifecycle, role in candidates:
            relationship = relationships.setdefault((kind, identifier, lifecycle), {
                'kind': kind, 'identifier': identifier, 'organization': None, 'lifecycle': lifecycle,
                'reported_role': role, 'effective_permissions': 'UNVERIFIED',
                'administrative_actions': 'UNVERIFIED', 'records': [], 'organization_names': []})
            if organization and organization not in relationship['organization_names']:
                relationship['organization_names'].append(organization)
            if row['record'] not in relationship['records']:
                relationship['records'].append(row['record'])
    for relationship in relationships.values():
        names = relationship['organization_names']
        if len(names) == 1:
            relationship['organization'] = names[0]
    return list(relationships.values())


def investigate(ev, methods=None):
    if methods is None:
        methods = registry(platform.system(), bool(os.environ.get('ANDROID_ROOT')))
    db = sqlite3.connect(str(ev.root / 'investigation.sqlite'))
    try:
        db.execute('CREATE TABLE IF NOT EXISTS attempts (method TEXT PRIMARY KEY, result TEXT NOT NULL)')
        rows = []
        for label, argv in methods:
            # One bounded attempt per method per evidence session. A new session remeasures.
            cached = db.execute('SELECT result FROM attempts WHERE method=?', (label,)).fetchone()
            if cached:
                rows.append(json.loads(cached[0]))
                continue
            rec, raw = ev.run('autonomous-'+label, argv, timeout=15)
            status = rec['status']
            stderr = (ev.root / rec['stderr']).read_text(encoding='utf-8', errors='replace') if rec.get('stderr') else ''
            if re.search(r'permission denial|permission denied|securityexception|access is denied', raw + '\n' + stderr, re.I):
                status = 'DENIED'
            facts = [list(f) for f in interpret(label, raw)] if status == 'OK' else []
            row = {'method': label, 'record': rec['id'], 'status': status,
                   'sha256': hashlib.sha256(raw.encode('utf-8')).hexdigest(), 'facts': facts,
                   'decision': 'collect independent local evidence; continue across registry'}
            db.execute('INSERT INTO attempts VALUES (?,?)', (label, json.dumps(row)))
            db.commit()
            rows.append(row)
    finally:
        db.close()
    positive = [r['record'] for r in rows if any(k == 'local_owner' or (k == 'local_mdm' and v == 'yes') for k,v in r['facts'])]
    negative = [r['record'] for r in rows if any(k == 'local_owner_absent' or (k == 'local_mdm' and v == 'no') for k,v in r['facts'])]
    state = 'CONFLICTING' if positive and negative else 'REPORTED_ACTIVE' if positive else 'REPORTED_ABSENT' if negative else 'PRESENTLY_UNVERIFIABLE'
    relationships = assess_relationships(rows)
    if state == 'CONFLICTING':
        for relationship in relationships:
            if relationship['lifecycle'] == 'REPORTED_ACTIVE' and relationship['kind'] != 'Microsoft Entra tenant':
                relationship['lifecycle'] = 'CONFLICTING'
                relationship['records'] = list(dict.fromkeys(relationship['records'] + negative))
    return {'relationships': relationships, 'local_management': state, 'positive_records': positive, 'negative_records': negative,
            'attempts': rows, 'scope': 'Evidence from local platform reports',
            'missing_evidence': ['Authoritative current service registration', 'Historical relationship records', 'Evidence of current administrative actions'],
            'remaining_methods': 'No unattempted methods in this local registry; external sources not exhausted'}
