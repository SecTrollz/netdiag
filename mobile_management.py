"""Read-only Apple Business Manager and Android Management inventory checks."""

import json
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urlsplit
from urllib.request import Request, build_opener

from dns_evidence import utc
from execution import checkpoint
from graph_management import NoRedirect, valid_token

APPLE = 'https://api-business.apple.com/v1'
GOOGLE = 'https://androidmanagement.googleapis.com/v1'


def read(base, path, params, token):
    url = base + path + ('?' + urlencode(params) if params else '')
    request = Request(url, headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
    try:
        with build_opener(NoRedirect()).open(request, timeout=10) as response:
            raw = response.read(1048577)
            if len(raw) > 1048576:
                return 'RESPONSE_TOO_LARGE', {}
        body = json.loads(raw)
        return ('OK', body) if isinstance(body, dict) else ('INVALID_RESPONSE', {})
    except HTTPError as exc:
        with exc:
            return {401: 'AUTHENTICATION_FAILED', 403: 'PERMISSION_DENIED', 429: 'THROTTLED'
                    }.get(exc.code, f'HTTP_{exc.code}'), {}
    except (OSError, URLError, ValueError):
        return 'REQUEST_FAILED', {}


def query(base, path, params, token):
    status, body = read(base, path, params, token)
    if status in ('REQUEST_FAILED', 'THROTTLED', 'HTTP_502', 'HTTP_503', 'HTTP_504'):
        time.sleep(1)
        return read(base, path, params, token)
    return status, body


def apple_details(record, serial, token):
    device_id = record.get('id')
    if not isinstance(device_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,256}', device_id):
        record['detail_query'] = 'DEVICE_ID_UNAVAILABLE'
        return
    path = '/orgDevices/' + quote(device_id, safe='')
    status, body = query(APPLE, path, {
        'fields[orgDevices]': 'serialNumber,status,addedToOrgDateTime,releasedFromOrgDateTime,updatedDateTime',
    }, token)
    record['detail_query'] = status
    device = body.get('data')
    attrs = device.get('attributes') if isinstance(device, dict) else None
    if status == 'OK':
        if device is None or not isinstance(attrs, dict) or (
            device.get('type') != 'orgDevices' or device.get('id') != device_id
            or attrs.get('serialNumber') != serial
        ):
            record['detail_query'] = 'DEVICE_MISMATCH'
        else:
            for field, output in (
                ('status', 'inventory_status'), ('addedToOrgDateTime', 'added_at'),
                ('releasedFromOrgDateTime', 'released_at'), ('updatedDateTime', 'updated_at'),
            ):
                if field in attrs:
                    record[output] = attrs[field]
    if record.get('inventory_status') == 'ASSIGNED':
        status, body = query(APPLE, path + '/assignedServer', {
            'fields[mdmServers]': 'serverName,serverType',
        }, token)
        record['assigned_service_query'] = status
        server = body.get('data')
        attrs = server.get('attributes') if isinstance(server, dict) else None
        if status == 'OK':
            if not isinstance(attrs, dict) or server.get('type') != 'mdmServers':
                record['assigned_service_query'] = 'INVALID_RESPONSE'
            else:
                record['assigned_service'] = {'id': server.get('id'),
                                              'name': attrs.get('serverName'),
                                              'type': attrs.get('serverType')}


def apple(serial, token):
    params = {'filter[serialNumber]': serial, 'fields[orgDevices]': 'serialNumber,status,addedToOrgDateTime'}
    result = {'matches': []}
    seen = set()
    for _ in range(5):
        status, body = query(APPLE, '/orgDevices', params, token)
        result['inventory_query'] = status
        if status != 'OK':
            break
        items = body.get('data')
        if not isinstance(items, list):
            result['inventory_query'] = 'INVALID_RESPONSE'
            break
        for item in items:
            attributes = item.get('attributes') if isinstance(item, dict) else None
            if isinstance(attributes, dict) and attributes.get('serialNumber') == serial:
                result['matches'].append({
                    'id': item.get('id'), 'inventory_status': attributes.get('status'),
                    'added_at': attributes.get('addedToOrgDateTime'),
                })
        links = body.get('links')
        continuation = links.get('next') if isinstance(links, dict) else None
        if not continuation:
            break
        try:
            url = urlsplit(continuation) if isinstance(continuation, str) else None
        except ValueError:
            url = None
        if (not url or url.scheme != 'https' or url.netloc != 'api-business.apple.com'
                or url.path != '/v1/orgDevices' or url.fragment or continuation in seen):
            result['inventory_query'] = 'INVALID_CONTINUATION'
            break
        parameters = parse_qsl(url.query, keep_blank_values=True)
        if any(key == 'filter[serialNumber]' and value != serial for key, value in parameters):
            result['inventory_query'] = 'INVALID_CONTINUATION'
            break
        params = [(key, value) for key, value in parameters if key != 'filter[serialNumber]']
        params.append(('filter[serialNumber]', serial))
        seen.add(continuation)
    else:
        result['inventory_query'] = 'PAGE_LIMIT'
    if result['inventory_query'] == 'OK' and len(result['matches']) == 1:
        apple_details(result['matches'][0], serial, token)
    return result


def android_history(record, serial, enterprise, token):
    previous = record.get('previousDeviceNames')
    if not isinstance(previous, list):
        return
    names = dict.fromkeys(name for name in previous if isinstance(name, str)
                         and name != record.get('name')
                         and re.fullmatch(re.escape(enterprise) + r'/devices/[A-Za-z0-9_-]+', name))
    history = []
    for name in list(names)[:5]:
        status, body = query(GOOGLE, '/' + name, {
            'fields': 'name,hardwareInfo(serialNumber),state,appliedState,enrollmentTime,lastStatusReportTime',
        }, token)
        entry = {'name': name, 'query': status}
        history.append(entry)
        if status != 'OK':
            continue
        hardware = body.get('hardwareInfo')
        if (body.get('name') != name or not isinstance(hardware, dict)
                or hardware.get('serialNumber') != serial):
            entry['query'] = 'DEVICE_MISMATCH'
            continue
        for field in ('state', 'appliedState', 'enrollmentTime', 'lastStatusReportTime'):
            if field in body:
                entry[field] = body[field]
    record['previous_enrollments'] = history
    if len(names) > 5:
        record['history_coverage'] = 'RECORD_LIMIT'


def android(serial, token, enterprise):
    enterprise_path = '/' + enterprise
    status, org = query(GOOGLE, enterprise_path, {'fields': 'name,enterpriseDisplayName'}, token)
    result = {'enterprise': enterprise, 'organization_query': status, 'matches': []}
    if status == 'OK' and org.get('name') == enterprise:
        result['organization'] = org.get('enterpriseDisplayName')
    params = {'pageSize': 100, 'fields': (
        'nextPageToken,devices(name,hardwareInfo(serialNumber),state,appliedState,'
        'enrollmentTime,lastStatusReportTime,lastPolicySyncTime,previousDeviceNames,appliedPolicyName,managementMode)'
    )}
    seen = set()
    for _ in range(5):
        status, body = query(GOOGLE, enterprise_path + '/devices', params, token)
        result['inventory_query'] = status
        if status != 'OK':
            break
        devices = body.get('devices', [])
        if not isinstance(devices, list):
            result['inventory_query'] = 'INVALID_RESPONSE'
            break
        for item in devices:
            hardware = item.get('hardwareInfo') if isinstance(item, dict) else None
            if isinstance(hardware, dict) and hardware.get('serialNumber') == serial:
                result['matches'].append({key: item[key] for key in (
                    'name', 'state', 'appliedState', 'enrollmentTime', 'lastStatusReportTime',
                    'appliedPolicyName', 'managementMode', 'lastPolicySyncTime', 'previousDeviceNames',
                ) if key in item})
        continuation = body.get('nextPageToken')
        if not continuation:
            break
        if not isinstance(continuation, str) or continuation in seen:
            result['inventory_query'] = 'INVALID_CONTINUATION'
            break
        seen.add(continuation)
        params['pageToken'] = continuation
    else:
        result['inventory_query'] = 'PAGE_LIMIT'
    if result['inventory_query'] == 'OK' and len(result['matches']) == 1:
        android_history(result['matches'][0], serial, enterprise, token)
    return result


def collect(ev, management):
    result = {'observed_at': utc(), 'evidence_file': 'mobile-management.json', 'providers': []}
    for provider, method, secret in (
        ('Apple Business Manager', 'apple-device-serial', 'NETDIAG_APPLE_ACCESS_TOKEN'),
        ('Android Management', 'android-device-serial', 'NETDIAG_ANDROID_ACCESS_TOKEN'),
    ):
        attempts = [row for row in management.get('attempts', []) if row['method'] == method]
        if not attempts:
            continue
        records = [row['record'] for row in attempts]
        serials = {value for row in attempts for key, value in row['facts'] if key == 'device_serial'}
        entry = {'provider': provider, 'local_records': records, 'matches': [],
                 'effective_permissions': 'UNVERIFIED', 'administrative_actions': 'UNVERIFIED'}
        result['providers'].append(entry)
        token = os.environ.get(secret)
        if len(serials) != 1:
            entry['inventory_query'] = 'DEVICE_SERIAL_UNAVAILABLE'
        elif not valid_token(token):
            entry['inventory_query'] = 'DEPLOYMENT_AUTHORIZATION_UNAVAILABLE'
        elif method == 'apple-device-serial':
            entry.update(apple(serials.pop(), token))
        else:
            enterprise = os.environ.get('NETDIAG_ANDROID_ENTERPRISE', '')
            if not re.fullmatch(r'enterprises/[A-Za-z0-9_-]+', enterprise):
                entry['inventory_query'] = 'ENTERPRISE_CONFIGURATION_UNAVAILABLE'
            else:
                entry.update(android(serials.pop(), token, enterprise))
        entry['access_scope'] = 'Configured service and matching local hardware serial'
        entry['assessment'] = (
            'AMBIGUOUS_MATCH' if len(entry['matches']) > 1 else
            'MATCHING_INVENTORY_RECORD' if entry['matches'] else
            'NO_VISIBLE_MATCH' if entry['inventory_query'] == 'OK' else 'UNVERIFIED'
        )
    if result['providers']:
        checkpoint(ev.root / result['evidence_file'], result)
        return result
    return {}
