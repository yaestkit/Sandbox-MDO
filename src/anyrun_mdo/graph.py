import os
import re
import time
from datetime import datetime, timedelta, timezone
from email import policy
from email.errors import MessageError
from email.parser import BytesParser
from io import BytesIO
from urllib.parse import quote, urlencode, urlsplit

import requests

from .config import MAX_INPUT_BYTES
from .retry import retry_delay


MDO = 'microsoftDefenderForOffice365'
COMMENT_LIMIT = 1000
COMMENT_TEXT_LIMIT = COMMENT_LIMIT - 96  # Reserve room for the job marker.


class GraphError(RuntimeError):
    def __init__(self, status, retry_after=0):
        self.status = status
        self.retry_after = retry_after
        super().__init__(f'Microsoft Graph returned HTTP {status}')


class OriginalEmailUnavailable(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class ResponseTooLarge(ValueError):
    pass


class IncidentPending(RuntimeError):
    """Wait for an incident association or redirect to settle."""


def message_identity(value):
    if not isinstance(value, str) or not value.strip():
        raise OriginalEmailUnavailable('missing_internet_message_id')
    value = value.strip()
    if len(value) > 998 or any(ord(c) < 33 for c in value):
        raise OriginalEmailUnavailable('invalid_internet_message_id')
    if value.startswith('<') and value.endswith('>'):
        value = value[1:-1]
    if not value or '<' in value or '>' in value:
        raise OriginalEmailUnavailable('invalid_internet_message_id')
    return '<' + value + '>'


def _analyzed_email_window(value):
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        day = (stamp.astimezone(timezone.utc) if stamp.tzinfo else stamp).date()
        return (day - timedelta(days=1)).isoformat(), (day + timedelta(days=1)).isoformat()
    except (ValueError, OverflowError):
        return None


class GraphClient:
    BASE = 'https://graph.microsoft.com/v1.0'

    def __init__(self, settings, session=None, token_provider=None):
        self.settings = settings
        self.session = session or requests.Session()
        self.token_provider = token_provider
        self._token = None
        self._expires = 0

    def token(self):
        if self.token_provider:
            return self.token_provider()
        if self._token and time.monotonic() < self._expires:
            return self._token
        tenant = self.settings.tenant
        if not re.fullmatch(r'[a-fA-F0-9-]{36}', tenant):
            raise ValueError('AzureTenantID must be the tenant GUID')
        client = os.environ.get('AzureClientID', '')
        secret = os.environ.get('AzureClientSecret', '')
        if not client or not secret:
            raise ValueError('AzureClientID and AzureClientSecret are required')
        response = self.session.post(f'https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token',
            data={'grant_type': 'client_credentials', 'client_id': client, 'client_secret': secret,
                  'scope': 'https://graph.microsoft.com/.default'},
            timeout=(5, 15), allow_redirects=False)
        if response.status_code != 200:
            raise GraphError(response.status_code, retry_delay(response.headers.get('Retry-After')))
        data = response.json()
        self._token = data['access_token']
        self._expires = time.monotonic() + max(1, int(data.get('expires_in', 3600)) - 120)
        return self._token

    def request(self, method, path, *, raw=False, **kwargs):
        url = self.BASE + path if path.startswith('/') else path
        p = urlsplit(url)
        if p.scheme != 'https' or p.netloc != 'graph.microsoft.com' or not p.path.startswith('/v1.0/'):
            raise ValueError('Refusing URL outside Microsoft Graph v1.0')
        for attempt in range(2):
            response = self.session.request(method, url,
                headers={'Authorization': 'Bearer ' + self.token(), 'Accept': '*/*' if raw else 'application/json',
                         'Prefer': 'IdType="ImmutableId"'},
                timeout=(5, 15), allow_redirects=False, stream=raw, **kwargs)
            try:
                if method == 'GET' and response.status_code == 401 and attempt == 0:
                    self._token = None
                    continue
                if not 200 <= response.status_code < 300:
                    raise GraphError(response.status_code, retry_delay(response.headers.get('Retry-After')))
                if raw:
                    with BytesIO() as data:
                        for chunk in response.iter_content(65536):
                            if data.tell() + len(chunk) > MAX_INPUT_BYTES:
                                raise ResponseTooLarge('input_too_large')
                            data.write(chunk)
                        return data.getvalue()
                return response.json() if response.content else {}
            finally:
                response.close()
        raise GraphError(401)

    def pages(self, path):
        seen = set()
        collection_path = urlsplit(self.BASE + path if path.startswith('/') else path).path
        for _ in range(self.settings.max_pages):
            if path in seen:
                raise ValueError('Graph pagination cycle')
            seen.add(path)
            values, path = self.collection_page(path, collection_path)
            yield from values
            if not path:
                return
        raise ValueError('Graph collection page limit exceeded')

    def collection_page(self, path, collection_path):
        if not isinstance(path, str) or urlsplit(self.BASE + path if path.startswith('/') else path).path != collection_path:
            raise ValueError('Graph pagination changed collection')
        result = self.request('GET', path)
        if not isinstance(result, dict) or not isinstance(result.get('value'), list):
            raise ValueError('Unexpected Graph collection response')
        next_link = result.get('@odata.nextLink')
        if next_link is not None and (not isinstance(next_link, str) or next_link == path or
                not next_link.startswith(self.BASE + collection_path.removeprefix('/v1.0') + '?')):
            raise ValueError('Invalid Graph pagination link')
        return result['value'], next_link

    def alert(self, alert_id):
        return self.request('GET', '/security/alerts_v2/' + quote(alert_id, safe=''))

    def mail_attachment_items(self, evidence):
        _, item_path = self.mailbox_message(evidence)
        path = item_path + '/attachments'
        query = urlencode({'$select': 'id,name,contentType,size', '$top': '50'})
        return path, self.pages(path + '?' + query)

    def attachment_bytes(self, path, attachment_id):
        if not isinstance(attachment_id, str) or not attachment_id:
            raise ValueError('Missing attachment ID')
        return self.request('GET', path + '/' + quote(attachment_id, safe='') + '/$value', raw=True)

    def analyzed_email_urls(self, network_id, recipient, received_at=None, *, alert_created_at=None,
                            list_cache=None, diagnostics=None):
        """Find the exact analyzed email and read its URL collection."""
        received_window = _analyzed_email_window(received_at)
        window = received_window or _analyzed_email_window(alert_created_at)
        # An alert can be created long after the email was received.
        windows = (window, None) if received_window is None and window is not None else (window,)
        cache = {} if list_cache is None else list_cache
        collection = '/security/collaboration/analyzedEmails'
        for bounds in windows:
            ids = self._analyzed_email_matches(collection, network_id, bounds, cache, diagnostics).get(recipient.casefold())
            if not ids:
                continue
            if None in ids:
                raise ValueError('Invalid analyzed email ID')
            if len(ids) > 1:
                raise ValueError('Multiple analyzed emails matched the alert evidence')
            path = collection + '/' + quote(next(iter(ids)), safe='') + '/urls'
            if diagnostics is not None:
                diagnostics['matched_emails'] += 1
            urls = []
            for item in self.pages(path):
                if diagnostics is not None:
                    diagnostics['url_rows'] += 1
                if isinstance(item, dict) and isinstance(item.get('url'), str):
                    urls.append(item['url'])
            return urls
        return []

    def _analyzed_email_matches(self, collection, network_id, window, cache, diagnostics):
        key = (network_id.casefold(), window)
        if key not in cache:
            try:
                cache[key] = self._list_analyzed_email_matches(collection, network_id, window, diagnostics)
            except (GraphError, requests.RequestException, ValueError) as error:
                cache[key] = error
        matches = cache[key]
        if isinstance(matches, Exception):
            raise matches
        return matches

    def _list_analyzed_email_matches(self, collection, network_id, window, diagnostics):
        network_literal = network_id.replace("'", "''")
        # Graph can return no rows for the combined filter even when both fields match.
        params = {'$filter': f"networkMessageId eq '{network_literal}'", '$top': '50'}
        if window is not None:
            params['startTime'], params['endTime'] = window
        if diagnostics is not None:
            diagnostics['list_requests'] += 1
            diagnostics['date_bounded_requests'] += int(window is not None)
            diagnostics['last_start_time'] = params.get('startTime')
            diagnostics['last_end_time'] = params.get('endTime')
        matches = {}
        for item in self.pages(collection + '?' + urlencode(params)):
            if diagnostics is not None:
                diagnostics['email_rows'] += 1
            if not isinstance(item, dict):
                raise ValueError('Invalid analyzed email response')
            actual_network = item.get('networkMessageId')
            if not isinstance(actual_network, str) or actual_network.casefold() != network_id.casefold():
                raise ValueError('Analyzed email did not match the alert evidence')
            actual_recipient = item.get('recipientEmailAddress')
            if not isinstance(actual_recipient, str):
                continue
            email_id = item.get('id')
            if not isinstance(email_id, str) or not email_id or email_id in ('.', '..'):
                email_id = None
            matches.setdefault(actual_recipient.casefold(), set()).add(email_id)
        return matches

    def mailbox_message(self, evidence):
        """Find one exact mailbox item without downloading its MIME."""
        recipient = evidence.get('recipientEmailAddress')
        if not isinstance(recipient, str) or not recipient.strip():
            raise OriginalEmailUnavailable('missing_recipient_email_address')
        recipient = recipient.strip()
        if len(recipient) > 320 or recipient.count('@') != 1 or any(ord(c) < 33 for c in recipient):
            raise OriginalEmailUnavailable('invalid_recipient_email_address')
        expected = message_identity(evidence.get('internetMessageId'))
        path = '/users/' + quote(recipient, safe='') + '/messages'
        query = urlencode({'$filter': "internetMessageId eq '" + expected.replace("'", "''") + "'",
                           '$select': 'id,internetMessageId', '$top': '2'})
        candidates = set()
        try:
            for item in self.pages(path + '?' + query):
                if not isinstance(item, dict) or not item.get('id') or message_identity(item.get('internetMessageId')) != expected:
                    raise OriginalEmailUnavailable('message_lookup_identity_mismatch')
                candidates.add(str(item['id']))
                if len(candidates) > 1:
                    raise OriginalEmailUnavailable('ambiguous_original_email')
        except (OriginalEmailUnavailable, requests.RequestException):
            raise
        except ValueError as error:
            raise OriginalEmailUnavailable('original_email_lookup_invalid') from error
        if not candidates:
            raise OriginalEmailUnavailable('original_email_not_found_in_recipient_mailbox')
        item_id = next(iter(candidates))
        return recipient.casefold() + '|' + expected + '|' + item_id, path + '/' + quote(item_id, safe='')

    def original_email(self, evidence):
        """Return the complete original MIME bytes, never a reconstructed email.

        Alert evidence provides identifiers, not the MIME body. Search all mail
        folders in the recipient mailbox (including Deleted Items), then fetch
        the unique exact match through /$value. No subject/date approximation.
        """
        identity, item_path = self.mailbox_message(evidence)
        expected = message_identity(evidence.get('internetMessageId'))
        try:
            raw = self.request('GET', item_path + '/$value', raw=True)
        except ResponseTooLarge as error:
            raise OriginalEmailUnavailable('original_email_too_large') from error
        if not raw:
            raise OriginalEmailUnavailable('original_email_empty')
        try:
            headers = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
        except (MessageError, ValueError) as error:
            raise OriginalEmailUnavailable('original_email_invalid_mime') from error
        ids = headers.get_all('Message-ID', [])
        if len(ids) != 1 or message_identity(str(ids[0])) != expected:
            raise OriginalEmailUnavailable('mime_message_id_mismatch')
        network_headers = headers.get_all('X-MS-Exchange-Organization-Network-Message-Id', [])
        if evidence.get('networkMessageId') and network_headers:
            expected_network = str(evidence['networkMessageId']).strip().casefold()
            if len(network_headers) != 1 or str(network_headers[0]).strip().casefold() != expected_network:
                raise OriginalEmailUnavailable('mime_network_message_id_mismatch')
        # Immutable Graph item ID (requested on every GET) distinguishes later
        # messages that reuse the same RFC Message-ID and survives folder moves.
        return identity, raw

    def alert_window(self, activated, since, through, next_link=None):
        filters = ["serviceSource eq 'microsoftDefenderForOffice365'",
                   f'lastUpdateDateTime ge {since}', f'lastUpdateDateTime lt {through}']
        if activated:
            filters.append(f'createdDateTime ge {activated}')
        return self.alert_page(filters, next_link)

    def alert_created_window(self, since, through, next_link=None):
        filters = ["serviceSource eq 'microsoftDefenderForOffice365'",
                   f'createdDateTime ge {since}', f'createdDateTime lt {through}']
        return self.alert_page(filters, next_link)

    def alert_page(self, filters, next_link):
        query = urlencode({'$filter': ' and '.join(filters), '$top': '100'})
        return self.collection_page(next_link or '/security/alerts_v2?' + query, '/v1.0/security/alerts_v2')

    def comment_once(self, alert_id, text, marker):
        alert = self.alert(alert_id)
        if alert.get('serviceSource') != MDO:
            raise ValueError('Refusing to comment on a non-MDO alert')
        self._comment_once('/security/alerts_v2/' + quote(alert_id, safe=''), alert, text, marker)

    def reopen_alert(self, alert_id):
        alert = self.request('PATCH', '/security/alerts_v2/' + quote(alert_id, safe=''), json={'status': 'inProgress'})
        if alert.get('status') != 'inProgress':
            raise RuntimeError('Microsoft Graph did not confirm the new alert status')

    def incident(self, incident_id):
        if not isinstance(incident_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,200}', incident_id):
            raise ValueError('Invalid incident ID')
        return self.request('GET', '/security/incidents/' + quote(incident_id, safe=''))

    def resolve_incident(self, incident_id):
        seen = set()
        for _ in range(5):
            if incident_id in seen:
                raise ValueError('Incident redirect cycle')
            seen.add(incident_id)
            incident = self.incident(incident_id)
            if incident.get('status') != 'redirected':
                return incident
            incident_id = str(incident.get('redirectIncidentId') or '')
        raise ValueError('Too many incident redirects')

    def incident_comment_once(self, incident_id, text, marker):
        incident = self.incident(incident_id)
        if incident.get('status') == 'redirected':
            raise IncidentPending('Incident was redirected before comment delivery')
        self._comment_once('/security/incidents/' + quote(incident_id, safe=''), incident, text, marker)

    def _comment_once(self, path, resource, text, marker):
        if any(marker in str(item.get('comment', '')) for item in (resource.get('comments') or [])):
            return
        # Bound the entire comment in UTF-16 code units, including its marker.
        marker_bytes = ('\n' + marker).encode('utf-16-le')
        budget = 2 * COMMENT_LIMIT - len(marker_bytes)
        if budget < 0:
            raise ValueError('Comment marker exceeds the comment limit')
        body = text.encode('utf-16-le')[:budget].decode('utf-16-le', errors='ignore') + '\n' + marker
        self.request('POST', path + '/comments', json={
            '@odata.type': 'microsoft.graph.security.alertComment', 'comment': body,
        })

    def update_incident_tags(self, incident_id, tags):
        self.request('PATCH', '/security/incidents/' + quote(incident_id, safe=''), json={'customTags': tags})
