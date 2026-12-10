"""Read-only Microsoft Graph collection for a locally identified Entra device."""

import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from dns_evidence import utc
from execution import checkpoint
from management_reference import identifier
import graph_directory


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def oauth_post(tenant, endpoint, fields):
    url = f'https://login.microsoftonline.com/{tenant}/oauth2/v2.0/{endpoint}'
    request = Request(url, data=urlencode(fields).encode(),
                      headers={'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        with build_opener(NoRedirect()).open(request, timeout=10) as response:
            raw = response.read(65537)
    except HTTPError as exc:
        if exc.code != 400 and exc.code != 401:
            return {}
        with exc:
            raw = exc.read(65537)
    except (OSError, ValueError):
        return {}
    try:
        result = json.loads(raw) if len(raw) <= 65536 else {}
        return result if isinstance(result, dict) else {}
    except (ValueError, UnicodeError):
        return {}


def valid_token(value):
    return isinstance(value, str) and bool(value) and not any(char.isspace() for char in value)


def access_token(tenant):
    # The deployment supplies its approved public client ID. Tokens and device
    # codes are kept in memory and excluded from all evidence files.
    try:
        client = identifier(os.environ.get('NETDIAG_GRAPH_CLIENT_ID'))
    except ValueError:
        return 'APP_REGISTRATION_UNAVAILABLE', None
    deployment_secret = os.environ.get('NETDIAG_GRAPH_CLIENT_SECRET')
    if deployment_secret:
        result = oauth_post(tenant, 'token', {
            'client_id': client, 'client_secret': deployment_secret,
            'grant_type': 'client_credentials', 'scope': 'https://graph.microsoft.com/.default',
        })
        token = result.get('access_token')
        if valid_token(token):
            return 'OK', token
        return 'DEPLOYMENT_AUTHENTICATION_FAILED', None
    start = oauth_post(tenant, 'devicecode', {
        'client_id': client, 'scope': 'https://graph.microsoft.com/.default',
    })
    code = start.get('user_code')
    secret = start.get('device_code')
    if (not isinstance(code, str) or not code.isascii() or not code.replace('-', '').isalnum()
            or not isinstance(secret, str) or not secret):
        return 'SIGN_IN_UNAVAILABLE', None
    interval = start.get('interval', 5)
    expires = start.get('expires_in', 0)
    if not isinstance(interval, int) or not isinstance(expires, int) or expires <= 0:
        return 'SIGN_IN_UNAVAILABLE', None
    interval = max(interval, 5)
    deadline = time.monotonic() + min(expires, 900)
    print(f'Open https://microsoft.com/devicelogin and enter {code} to authorize read-only collection.',
          flush=True)
    while time.monotonic() + interval < deadline:
        time.sleep(interval)
        result = oauth_post(tenant, 'token', {
            'grant_type': 'urn:ietf:params:oauth:grant-type:device_code',
            'client_id': client, 'device_code': secret,
        })
        token = result.get('access_token')
        if valid_token(token):
            return 'OK', token
        error = result.get('error')
        if error == 'slow_down':
            interval += 5
        elif error != 'authorization_pending':
            return 'AUTHENTICATION_FAILED', None
    return 'SIGN_IN_EXPIRED', None


def graph_get(path, params, token):
    query = '?' + urlencode(params) if params else ''
    request = Request('https://graph.microsoft.com/v1.0' + path + query,
                      headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
    try:
        with build_opener(NoRedirect()).open(request, timeout=10) as response:
            raw = response.read(1048577)
            if len(raw) > 1048576:
                return 'RESPONSE_TOO_LARGE', {}
            data = json.loads(raw)
            return ('OK', data) if isinstance(data, dict) else ('INVALID_RESPONSE', {})
    except HTTPError as exc:
        return {401: 'AUTHENTICATION_FAILED', 403: 'PERMISSION_DENIED', 404: 'NOT_FOUND',
                429: 'THROTTLED'}.get(exc.code, 'HTTP_' + str(exc.code)), {}
    except (ValueError, URLError, OSError):
        return 'REQUEST_FAILED', {}


def collect(ev, management):
    bindings = {}
    for row in management.get('attempts', []):
        facts = row['facts']
        devices = {value for key, value in facts if key == 'device_id'}
        tenants = {value for key, value in facts if key == 'tenant_record'}
        if len(tenants) == len(devices) == 1 and ['AzureAdJoined', 'yes'] in facts:
            bindings.setdefault((identifier(tenants.pop()), identifier(devices.pop())), []).append(row['record'])
    result = {'status': 'NO_ENTRA_DEVICE_BINDING', 'devices': []}
    for (tenant, device), records in bindings.items():
        status, token = access_token(tenant)
        entry = {'tenant_id': tenant, 'device_id': device, 'local_records': records,
                 'authentication': status, 'queries': {}, 'registration': 'UNVERIFIED',
                 'management': 'UNVERIFIED', 'effective_permissions': 'UNVERIFIED',
                 'administrative_actions': 'UNVERIFIED'}
        result['devices'].append(entry)
        if not token:
            continue
        path = "/devices(deviceId='" + device + "')"
        properties = 'id,deviceId,accountEnabled,isManaged,trustType,registrationDateTime'
        registry_status, registration = graph_get(path, {'$select': properties}, token)
        organization_status, organization = graph_get('/organization', {'$select': 'id,displayName'}, token)
        mdm_properties = 'id,azureADDeviceId,managementAgent,enrolledDateTime,lastSyncDateTime,deviceActionResults'
        mdm_status, managed = graph_get('/deviceManagement/managedDevices', {
            '$filter': "azureADDeviceId eq '" + device + "'", '$select': mdm_properties,
        }, token)
        entry['queries'] = {'registration': registry_status, 'organization': organization_status,
                            'intune': mdm_status}

        if registry_status == 'OK' and str(registration.get('deviceId')).lower() == device:
            entry['registration'] = 'GRAPH_RECORD_FOUND'
            entry['registration_record'] = {key: registration[key] for key in properties.split(',')
                                            if key in registration}
        organizations = organization.get('value')
        if organization_status == 'OK' and isinstance(organizations, list):
            for candidate in organizations:
                if isinstance(candidate, dict) and str(candidate.get('id')).lower() == tenant:
                    entry['organization'] = candidate.get('displayName')
                    break

        rows = managed.get('value')
        if mdm_status == 'OK' and isinstance(rows, list):
            matches = [{key: row[key] for key in mdm_properties.split(',') if key in row}
                       for row in rows if isinstance(row, dict)
                       and str(row.get('azureADDeviceId')).lower() == device]
            if matches:
                entry['management'] = 'INTUNE_RECORD_FOUND'
                entry['intune_records'] = matches
                actions = [action for row in matches if isinstance(row.get('deviceActionResults'), list)
                           for action in row['deviceActionResults'] if isinstance(action, dict)]
                if actions:
                    entry['administrative_actions'] = actions
            elif not rows and not managed.get('@odata.nextLink'):
                entry['management'] = 'NO_VISIBLE_INTUNE_RECORD'

        entry['relationship_history'], entry['administrator_permissions'] = graph_directory.collect(
            graph_get, token, entry
        )

    if result['devices']:
        result['status'] = ('QUERIED' if any(row['queries'] for row in result['devices'])
                            else 'AUTHORIZATION_UNAVAILABLE')
    result['observed_at'] = utc()
    result['evidence_file'] = 'graph-management.json'
    checkpoint(ev.root / result['evidence_file'], result)
    return result
