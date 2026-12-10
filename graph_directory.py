"""Read-only Entra device audit history and directory role grants."""

from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlsplit

from management_reference import identifier


def pages(get, path, params, token):
    rows = []
    visited = set()
    for _ in range(5):
        status, body = get(path, params, token)
        if status != 'OK':
            return status, rows
        values = body.get('value')
        if not isinstance(values, list) or any(not isinstance(row, dict) for row in values):
            return 'INVALID_RESPONSE', rows
        rows.extend(values)
        link = body.get('@odata.nextLink')
        if not link:
            return 'OK', rows
        if not isinstance(link, str) or link in visited:
            return 'INVALID_CONTINUATION', rows
        visited.add(link)
        try:
            url = urlsplit(link)
        except ValueError:
            return 'INVALID_CONTINUATION', rows
        if (url.scheme != 'https' or url.netloc != 'graph.microsoft.com'
                or url.path != '/v1.0' + path or url.fragment):
            return 'INVALID_CONTINUATION', rows
        params = parse_qsl(url.query, keep_blank_values=True)
    return 'PAGE_LIMIT', rows


def history(get, token, object_id, registration, intune_records):
    since = (datetime.now(timezone.utc) - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
    status, rows = 'DIRECTORY_OBJECT_UNAVAILABLE', []
    if object_id:
        target = f"targetResources/any(target:target/id eq '{object_id}')"
        status, rows = pages(get, '/auditLogs/directoryAudits', {
            '$filter': f'activityDateTime ge {since} and {target}',
            '$select': 'id,activityDateTime,activityDisplayName,result,targetResources',
        }, token)
    evidence = []
    if registration.get('registrationDateTime'):
        evidence.append({'source': 'Entra registration', 'event': 'REGISTERED',
                         'timestamp': registration['registrationDateTime'], 'id': object_id})
    for row in intune_records:
        for field, event in [('enrolledDateTime', 'ENROLLED'), ('lastSyncDateTime', 'LAST_SYNC')]:
            if row.get(field):
                evidence.append({'source': 'Intune managed device', 'event': event,
                                 'timestamp': row[field], 'id': row.get('id')})
    for row in rows:
        targets = row.get('targetResources')
        if not isinstance(targets, list) or not any(
            isinstance(item, dict) and str(item.get('id')).lower() == object_id for item in targets
        ):
            continue
        evidence.append({'source': 'Entra directory audit', 'event': row.get('activityDisplayName'),
                         'timestamp': row.get('activityDateTime'), 'id': row.get('id'),
                         'result': row.get('result')})
    evidence.sort(key=lambda row: str(row['timestamp'] or ''))
    return {'status': status, 'requested_since': since, 'events': evidence,
            'coverage': 'Current directory object and visible audit records within the requested window'}


def permissions(get, token, object_id):
    unit_status, memberships = pages(get, '/devices/' + object_id + '/memberOf',
                                    {'$select': 'id'}, token)
    scopes = {'/'}
    for membership in memberships:
        if membership.get('@odata.type') == '#microsoft.graph.administrativeUnit':
            try:
                scopes.add('/administrativeUnits/' + identifier(membership.get('id')))
            except ValueError:
                continue
    query_status = {}
    assignments = []
    for scope in sorted(scopes)[:8]:
        status, rows = pages(get, '/roleManagement/directory/roleAssignments', {
            '$filter': "directoryScopeId eq '" + scope + "'",
            '$select': 'id,principalId,roleDefinitionId,directoryScopeId,appScopeId',
            '$expand': 'roleDefinition',
        }, token)
        query_status[scope] = status
        assignments.extend(row for row in rows if row.get('directoryScopeId') == scope)
    status = 'OK' if unit_status == 'OK' and len(scopes) == len(query_status) and all(
        value == 'OK' for value in query_status.values()
    ) else 'PARTIAL'
    grants = []
    unresolved = []
    for assignment in assignments:
        if assignment.get('appScopeId') not in (None, '/'):
            continue
        definition = assignment.get('roleDefinition')
        if not isinstance(definition, dict) or definition.get('isEnabled') is not True:
            unresolved.append(assignment.get('id'))
            continue
        permissions = definition.get('rolePermissions')
        if not isinstance(permissions, list):
            unresolved.append(assignment.get('id'))
            continue
        for block in permissions:
            if not isinstance(block, dict) or not isinstance(block.get('allowedResourceActions'), list):
                continue
            actions = sorted({action for action in block['allowedResourceActions']
                              if isinstance(action, str) and action.startswith('microsoft.directory/devices/')})
            if actions:
                grants.append({
                    'assignment_id': assignment.get('id'), 'principal_id': assignment.get('principalId'),
                    'scope': assignment['directoryScopeId'], 'role_id': assignment.get('roleDefinitionId'),
                    'role': definition.get('displayName'), 'allowed_actions': actions,
                    'condition': block.get('condition'), 'excluded_actions': block.get('excludedResourceActions'),
                    'assessment': ('ROLE_GRANT_REPORTED' if not block.get('condition')
                                   and not block.get('excludedResourceActions') else 'CONDITIONAL_OR_EXCLUDED'),
                })
    return {'status': status, 'directory_grants': grants, 'unresolved_assignments': unresolved,
            'administrative_unit_query': unit_status, 'assignment_queries': query_status,
            'coverage': 'Entra directory grants at tenant scope and in directly visible administrative units',
            'unresolved_scope': ['Group and principal expansion', 'Conditional grants',
                                 'Intune RBAC and policy constraints']}


def collect(get, token, entry):
    try:
        object_id = identifier(entry.get('registration_record', {}).get('id'))
    except ValueError:
        return (
            history(get, token, None, {}, entry.get('intune_records', [])),
            {'status': 'DIRECTORY_OBJECT_UNAVAILABLE'},
        )
    return (
        history(get, token, object_id, entry['registration_record'], entry.get('intune_records', [])),
        permissions(get, token, object_id),
    )
