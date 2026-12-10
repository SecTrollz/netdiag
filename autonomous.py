"""Persistent, bounded read-only investigation of local management evidence."""
import hashlib
import json
import os
import platform
import re
import sqlite3
from pathlib import Path
import path_ownership


def registry(system, android):
    methods = path_ownership.probes(system, android)
    if android:
        methods += [('android-policy', ['dumpsys', 'device_policy'])]
    elif system == 'Darwin':
        methods += [('apple-enrollment-profiles', ['profiles', 'list', '-type', 'configuration'])]
    elif system == 'Windows':
        methods += [('windows-mdm-enrollments', ['reg', 'query', r'HKLM\SOFTWARE\Microsoft\Enrollments'])]
    return methods


def interpret(label, raw):
    facts = []
    if label in ('android-owners', 'android-owner-fallback'):
        for line in raw.splitlines():
            if re.search(r'\b(DeviceOwner|ProfileOwner|Device Owner|Profile Owner)\b', line, re.I):
                for value in path_ownership.observations(label, line):
                    facts.append(('local_owner', value['value']))
        if re.search(r'(?im)^\s*(?:0 owners?:?|no owners?\.?|no device or profile owners?\.?)\s*$', raw):
            facts.append(('local_owner_absent', 'reported'))
    elif label.startswith('apple-enrollment'):
        match = re.search(r'(?im)^\s*MDM enrollment\s*:\s*(Yes|No)\b', raw)
        if match:
            facts.append(('local_mdm', match.group(1).lower()))
    elif label.startswith('windows-'):
        for item in path_ownership.identities(label, raw):
            facts.append(('tenant_record', item['organization_id']))
        if label == 'windows-registration':
            for key in ('AzureAdJoined', 'WorkplaceJoined', 'DomainJoined'):
                match = re.search(r'(?im)^\s*'+key+r'\s*:\s*(YES|NO)\s*$', raw)
                if match:
                    facts.append((key, match.group(1).lower()))
    return facts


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
            if re.search(r'permission denial|permission denied|securityexception|access is denied', raw, re.I):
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
    return {'local_management': state, 'positive_records': positive, 'negative_records': negative,
            'attempts': rows, 'scope': 'Local platform reports only; no portal verification',
            'missing_evidence': ['Authoritative current service registration', 'Historical relationship records', 'Evidence of current administrative actions'],
            'remaining_methods': 'No unattempted methods in this local registry; external sources not exhausted'}
