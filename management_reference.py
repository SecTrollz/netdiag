"""Correlate signed management exports with device-scoped local evidence."""

from datetime import datetime, timedelta, timezone
import re

from path_ownership import UUID


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError('Expected an ISO 8601 timestamp')
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError('Timestamp requires a timezone')
    return result


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(UUID, value):
        raise ValueError('Expected a UUID')
    return value.lower()


def descriptions(value):
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item or not item.isprintable() for item in value
    ):
        raise ValueError('Expected a list of printable descriptions')
    return sorted(set(value))


def compare(management, reference, now=None):
    """Assess current and historical claims from an explicitly trusted signing key."""
    now = now or datetime.now(timezone.utc)
    result = {'sources': [], 'relationships': []}
    if not reference:
        return result
    source_record = reference['record']
    if not reference['signature_valid']:
        result['sources'].append({'record': source_record, 'status': 'INVALID_SIGNATURE'})
        return result

    bindings = {}
    for attempt in management.get('attempts', []):
        facts = attempt['facts']
        devices = {value for key, value in facts if key == 'device_id'}
        tenants = {value for key, value in facts if key == 'tenant_record'}
        if len(devices) == len(tenants) == 1 and ['AzureAdJoined', 'yes'] in facts:
            bindings.setdefault((tenants.pop(), devices.pop()), []).append(attempt['record'])

    for index, claim in enumerate(reference['claims']):
        if not isinstance(claim, dict) or claim.get('type') != 'entra-device-management':
            continue
        source = {'record': source_record, 'claim_index': index}
        result['sources'].append(source)
        try:
            device = identifier(claim['device_id'])
            tenant = identifier(claim['organization_id'])
            observed = timestamp(claim['observed_at'])
            name = claim['organization']
            if not isinstance(name, str) or not name.strip() or not name.isprintable():
                raise ValueError('Expected a printable organization name')
            state = claim['state']
            if state not in ('active', 'ended') or observed > now:
                raise ValueError('Invalid state or future observation')
            permissions = descriptions(claim['effective_permissions'])
            actions = descriptions(claim['administrative_actions'])
        except (KeyError, ValueError, OverflowError):
            source['status'] = 'INVALID_CLAIM'
            continue

        records = bindings.get((tenant, device), [])
        if not records:
            source['status'] = 'DEVICE_NOT_BOUND'
            continue
        recent = now - observed <= timedelta(hours=24)
        lifecycle = 'CURRENT_OR_HISTORICAL_UNKNOWN'
        if state == 'ended':
            lifecycle = 'SIGNED_HISTORICAL'
        elif recent:
            lifecycle = 'SIGNED_ACTIVE'

        source['status'] = 'COMPARED'
        result['relationships'].append({
            'organization': name, 'organization_id': tenant, 'device_id': device,
            'lifecycle': lifecycle, 'observed_at': observed.isoformat(),
            'effective_permissions': permissions if lifecycle == 'SIGNED_ACTIVE' else None,
            'administrative_actions': actions,
            'local_records': records, 'reference_record': source_record,
            'claim_index': index,
        })

    # A signer can issue competing snapshots. Use freshness for ordering and
    # suppress current permissions when equally recent snapshots disagree.
    latest = {}
    for relationship in result['relationships']:
        key = (relationship['device_id'], relationship['organization_id'])
        observed = timestamp(relationship['observed_at'])
        latest[key] = max(observed, latest.get(key, observed))
    for relationship in result['relationships']:
        key = (relationship['device_id'], relationship['organization_id'])
        current = timestamp(relationship['observed_at']) == latest[key]
        relationship['latest_snapshot'] = current
        if not current:
            relationship['effective_permissions'] = None
            if relationship['lifecycle'] == 'SIGNED_ACTIVE':
                relationship['lifecycle'] = 'SIGNED_PAST_OBSERVATION'
    groups = {}
    for relationship in result['relationships']:
        if relationship['latest_snapshot']:
            key = (relationship['device_id'], relationship['organization_id'])
            groups.setdefault(key, []).append(relationship)
    for snapshots in groups.values():
        states = {(row['lifecycle'], tuple(row['effective_permissions'] or [])) for row in snapshots}
        if len(states) > 1:
            for row in snapshots:
                row['lifecycle'] = 'CONFLICTING'
                row['effective_permissions'] = None
    return result
