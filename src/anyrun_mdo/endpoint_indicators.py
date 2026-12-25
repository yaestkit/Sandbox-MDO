"""Import completed Sandbox indicators into Microsoft Defender for Endpoint."""

import ipaddress
import re
import time
from http import HTTPStatus

import requests

from .artifacts import MAX_DOMAIN_LENGTH, valid_url
from .entra import client_credentials
from .formatting import get_task_url
from .retry import delivery_delay, retry_delay

IMPORT_URL = 'https://api.security.microsoft.com/api/indicators/import'
TOKEN_SCOPE = 'https://api.securitycenter.microsoft.com/.default'
BATCH_SIZE = 500
IMPORT_ATTEMPTS = 8
IMPORT_COMMENT = 'endpoint_indicators'
INDICATOR_TYPES = {'sha256': 'FileSha256', 'ip': 'IpAddress', 'domain': 'DomainName', 'url': 'Url'}
SEVERITY = {1: 'Medium', 2: 'High'}
DOMAIN = re.compile(
    r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+'
)


class IndicatorImportError(RuntimeError):
    def __init__(self, reason, status=None, retry_after=0):
        super().__init__(reason)
        self.status = status
        self.retry_after = retry_after


def _indicator_value(kind, raw):
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if kind == 'sha256':
        return value.lower() if re.fullmatch(r'[a-fA-F0-9]{64}', value) else None
    if kind == 'ip':
        try:
            return str(ipaddress.ip_address(value)) if '%' not in value else None
        except ValueError:
            return None
    if kind == 'domain':
        return _domain(value)
    return value if kind == 'url' and valid_url(value) else None


def plan_indicator_import(action, indicators):
    if action == 'Disabled':
        return None
    candidates = {}
    for item in indicators:
        kind = str(item.get('type', '')).lower()
        value = _indicator_value(kind, item.get('ioc'))
        if value is not None:
            key = (INDICATOR_TYPES[kind], value)
            candidates[key] = max(item['reputation'], candidates.get(key, 0))
    if not candidates:
        return None
    return {
        'state': 'pending',
        'action': action,
        'accepted': 0,
        'rejected': 0,
        'pending': [
            {'indicatorType': kind, 'indicatorValue': value, 'severity': SEVERITY[reputation]}
            for (kind, value), reputation in candidates.items()
        ],
    }


def _response_json(response, operation):
    if not HTTPStatus.OK <= response.status_code < HTTPStatus.MULTIPLE_CHOICES:
        raise IndicatorImportError(
            f'{operation}_http_{response.status_code}',
            response.status_code,
            retry_delay(response.headers.get('Retry-After')),
        )
    try:
        data = response.json()
    except ValueError as error:
        raise IndicatorImportError(f'{operation}_invalid_response') from error
    if not isinstance(data, dict):
        raise IndicatorImportError(f'{operation}_invalid_response')
    return data


def _submit_batch(tenant, action, task_uuid, batch):
    attributes = {
        'title': 'IoC from ANY.RUN Sandbox',
        'description': get_task_url(task_uuid),
        'action': action,
        'generateAlert': True,
    }
    with requests.Session() as session:
        with client_credentials(session, tenant, TOKEN_SCOPE) as response:
            token = _response_json(response, 'endpoint_token').get('access_token')
        if not isinstance(token, str) or not token:
            raise IndicatorImportError('endpoint_token_invalid_response')
        with session.post(
            IMPORT_URL,
            json={'Indicators': [{**indicator, **attributes} for indicator in batch]},
            headers={'Authorization': f'Bearer {token}'},
            timeout=(5, 15),
            allow_redirects=False,
        ) as response:
            results = _response_json(response, 'endpoint_import').get('value')
    if (
        not isinstance(results, list)
        or len(results) != len(batch)
        or any(
            not isinstance(row, dict) or type(row.get('isFailed')) is not bool for row in results
        )
    ):
        raise IndicatorImportError('endpoint_import_invalid_response')
    return sum(row['isFailed'] for row in results)


def flush_indicator_import(settings, session):
    """Deliver one batch independently of Sandbox and Defender alert delivery."""
    analysis = session.data.get('analysis', {})
    delivery = analysis.get('endpoint_indicator_import')
    if not delivery or delivery['state'] != 'pending':
        return None
    if settings.defender_indicator_action != delivery['action']:
        delivery['state'] = 'cancelled_configuration_changed'
        delivery['cancelled'] = len(delivery.pop('pending'))
        _finish_import(session, delivery)
        return None

    timestamp = int(time.time())
    if delivery.get('next_check_at', 0) > timestamp:
        return delivery['next_check_at']
    batch = delivery['pending'][:BATCH_SIZE]
    session.check()
    try:
        rejected = _submit_batch(settings.tenant, delivery['action'], analysis['task_uuid'], batch)
    except (IndicatorImportError, requests.RequestException, ValueError) as error:
        _record_import_failure(delivery, error)
    else:
        delivery['accepted'] += len(batch) - rejected
        delivery['rejected'] += rejected
        delivery.pop('error', None)
        delivery.pop('attempts', None)
        del delivery['pending'][: len(batch)]
        if delivery['pending']:
            delivery['next_check_at'] = int(time.time())
        else:
            delivery['state'] = 'completed_with_rejections' if delivery['rejected'] else 'completed'

    if delivery['state'] == 'pending':
        session.save()
        return delivery['next_check_at']

    delivery.pop('pending')
    _finish_import(session, delivery)
    return None


def _finish_import(session, delivery):
    delivery.pop('next_check_at', None)
    text = (
        f'Microsoft Defender for Endpoint indicator import ({delivery["action"]}). '
        f'Accepted {delivery["accepted"]}. Rejected {delivery["rejected"]}.'
    )
    if delivery.get('cancelled'):
        text += ' Import stopped because the action changed.'
        text += f' Remaining indicators: {delivery["cancelled"]}.'
    if delivery.get('unconfirmed'):
        text += (
            f' Defender did not confirm {delivery["unconfirmed"]} indicators ({delivery["error"]}).'
        )
    if delivery['accepted']:
        text += ' View the accepted indicators in Settings → Endpoints → Indicators.'
    session.data['messages'][IMPORT_COMMENT] = text
    session.save()


def _record_import_failure(delivery, error):
    attempts = delivery.get('attempts', 0) + 1
    status = getattr(error, 'status', None)
    delivery['attempts'] = attempts
    delivery['error'] = (
        str(error) if isinstance(error, IndicatorImportError) else type(error).__name__
    )
    transient = status is None or status in {408, 429} or status >= HTTPStatus.INTERNAL_SERVER_ERROR
    if transient and attempts < IMPORT_ATTEMPTS and not isinstance(error, ValueError):
        delivery['next_check_at'] = int(time.time()) + delivery_delay(
            attempts, getattr(error, 'retry_after', 0)
        )
        return
    delivery['unconfirmed'] = len(delivery['pending'])
    delivery['state'] = 'failed'


def _domain(value):
    try:
        domain = value.removesuffix('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    return domain if len(domain) <= MAX_DOMAIN_LENGTH and DOMAIN.fullmatch(domain) else None
