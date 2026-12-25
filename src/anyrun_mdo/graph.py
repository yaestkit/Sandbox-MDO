import time
from datetime import UTC, datetime, timedelta
from email import policy
from email.errors import MessageError
from email.parser import BytesParser
from http import HTTPStatus
from io import BytesIO
from urllib.parse import quote, urlencode, urlsplit

import requests

from .artifacts import FIRST_VISIBLE, valid_graph_id
from .config import MAX_INPUT_BYTES
from .entra import client_credentials
from .formatting import COMMENT_LIMIT, shorten, units
from .retry import retry_delay

MAX_RECIPIENT_LENGTH = 320
MAX_MESSAGE_ID = 998
MDO = 'microsoftDefenderForOffice365'
GET_RETRIES = {500, 502, 503, 504}
GET_ATTEMPTS = 3


class GraphError(RuntimeError):
    def __init__(self, status, retry_after=0):
        self.status = status
        self.retry_after = retry_after or (60 if status == HTTPStatus.TOO_MANY_REQUESTS else 0)
        super().__init__(f'Microsoft Graph returned HTTP {status}')


RETRIEVAL_ERRORS = (GraphError, ValueError, requests.RequestException)


class OriginalEmailUnavailable(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class GraphPageLimit(ValueError):
    pass


class ResponseTooLarge(ValueError):
    pass


class IncidentPending(RuntimeError):
    """Wait for an incident association or redirect to settle."""


def message_identity(value):
    if not isinstance(value, str) or not value.strip():
        raise OriginalEmailUnavailable('missing_internet_message_id')
    value = value.strip()
    if len(value) > MAX_MESSAGE_ID or any(ord(c) < FIRST_VISIBLE for c in value):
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
        day = (stamp.astimezone(UTC) if stamp.tzinfo else stamp).date()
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
        with client_credentials(
            self.session, self.settings.tenant, 'https://graph.microsoft.com/.default'
        ) as response:
            if response.status_code != HTTPStatus.OK:
                raise GraphError(
                    response.status_code, retry_delay(response.headers.get('Retry-After'))
                )
            data = response.json()
        token = data.get('access_token') if isinstance(data, dict) else None
        if not isinstance(token, str) or not token.strip():
            raise ValueError('Missing Graph access token')
        lifetime = data.get('expires_in', 3600)
        if isinstance(lifetime, str) and lifetime.isdecimal():
            lifetime = int(lifetime)
        if type(lifetime) is not int or lifetime <= 0:
            raise ValueError('Invalid Graph token lifetime')
        self._expires = time.monotonic() + max(0, lifetime - 120)
        self._token = token
        return self._token

    def request(self, method, path, *, raw=False, **kwargs):
        url = self.BASE + path if path.startswith('/') else path
        p = urlsplit(url)
        if (
            p.scheme != 'https'
            or p.netloc != 'graph.microsoft.com'
            or not p.path.startswith('/v1.0/')
        ):
            raise ValueError('Refusing URL outside Microsoft Graph v1.0')
        refreshed = False
        attempt = 0
        while True:
            attempt += 1
            response = self.session.request(
                method,
                url,
                headers={
                    'Authorization': 'Bearer ' + self.token(),
                    'Accept': '*/*' if raw else 'application/json',
                    'Prefer': 'IdType="ImmutableId"',
                },
                timeout=(5, 15),
                allow_redirects=False,
                stream=raw,
                **kwargs,
            )
            try:
                status = response.status_code
                retry_after = retry_delay(response.headers.get('Retry-After'))
                can_retry = attempt < GET_ATTEMPTS
                if status == HTTPStatus.UNAUTHORIZED and not refreshed and can_retry:
                    refreshed = True
                    self._token = None
                    continue
                if HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES:
                    return self._read_response(response, raw)
                if method != 'GET' or not can_retry or retry_after or status not in GET_RETRIES:
                    raise GraphError(status, retry_after)
            finally:
                response.close()
            time.sleep(2 ** (attempt - 1))

    @staticmethod
    def _read_response(response, raw):
        if not raw:
            return response.json() if response.content else {}
        with BytesIO() as data:
            for chunk in response.iter_content(65536):
                if data.tell() + len(chunk) > MAX_INPUT_BYTES:
                    raise ResponseTooLarge('input_too_large')
                data.write(chunk)
            return data.getvalue()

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
        raise GraphPageLimit('Graph collection page limit exceeded')

    def collection_page(self, path, collection_path):
        if (
            not isinstance(path, str)
            or urlsplit(self.BASE + path if path.startswith('/') else path).path != collection_path
        ):
            raise ValueError('Graph pagination changed collection')
        result = self.request('GET', path)
        if not isinstance(result, dict) or not isinstance(result.get('value'), list):
            raise ValueError('Unexpected Graph collection response')
        next_link = result.get('@odata.nextLink')
        if next_link is not None and (
            not isinstance(next_link, str)
            or next_link == path
            or not next_link.startswith(self.BASE + collection_path.removeprefix('/v1.0') + '?')
        ):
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

    def analyzed_email_urls(
        self,
        network_id,
        recipient,
        received_at=None,
        *,
        alert_created_at=None,
        list_cache=None,
    ):
        """Find the exact analyzed email and read its URL collection."""
        received_window = _analyzed_email_window(received_at)
        window = received_window or _analyzed_email_window(alert_created_at)
        # An alert can be created long after the email was received.
        windows = (window, None) if received_window is None and window is not None else (window,)
        cache = {} if list_cache is None else list_cache
        collection = '/security/collaboration/analyzedEmails'
        for bounds in windows:
            ids = self._analyzed_email_matches(network_id, recipient, bounds, cache)
            if not ids:
                continue
            if None in ids:
                raise ValueError('Invalid analyzed email ID')
            if len(ids) > 1:
                raise ValueError('Multiple analyzed emails matched the alert evidence')
            path = collection + '/' + quote(next(iter(ids)), safe='') + '/urls'
            return [
                item['url']
                for item in self.pages(path)
                if isinstance(item, dict) and isinstance(item.get('url'), str)
            ]
        return []

    def _analyzed_email_matches(self, network_id, recipient, window, cache):
        key = (network_id.casefold(), window)
        if key not in cache:
            try:
                cache[key] = self._list_analyzed_email_matches(network_id, window)
            except (GraphError, requests.RequestException, ValueError) as error:
                cache[key] = error
        matches = cache[key]
        if isinstance(matches, GraphPageLimit):
            # A broad search must finish before it can establish a unique match.
            exact = self._list_analyzed_email_matches(network_id, window, recipient)
            if recipient.casefold() not in exact:
                raise matches
            return exact[recipient.casefold()]
        if isinstance(matches, Exception):
            raise matches
        return matches.get(recipient.casefold())

    def _list_analyzed_email_matches(self, network_id, window, recipient=None):
        collection = '/security/collaboration/analyzedEmails'
        network_literal = network_id.replace("'", "''")
        # Graph can return no rows for the combined filter even when both fields match.
        params = {'$filter': f"networkMessageId eq '{network_literal}'", '$top': '50'}
        if recipient is not None:
            address = recipient.replace("'", "''")
            params['$filter'] += f" and recipientEmailAddress eq '{address}'"
        if window is not None:
            params['startTime'], params['endTime'] = window
        matches = {}
        for item in self.pages(collection + '?' + urlencode(params)):
            if not isinstance(item, dict):
                raise ValueError('Invalid analyzed email response')
            actual_network = item.get('networkMessageId')
            if (
                not isinstance(actual_network, str)
                or actual_network.casefold() != network_id.casefold()
            ):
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
        if (
            len(recipient) > MAX_RECIPIENT_LENGTH
            or recipient.count('@') != 1
            or any(ord(c) < FIRST_VISIBLE for c in recipient)
        ):
            raise OriginalEmailUnavailable('invalid_recipient_email_address')
        expected = message_identity(evidence.get('internetMessageId'))
        path = '/users/' + quote(recipient, safe='') + '/messages'
        query = urlencode(
            {
                '$filter': "internetMessageId eq '" + expected.replace("'", "''") + "'",
                '$select': 'id,internetMessageId',
                '$top': '2',
            }
        )
        candidates = set()
        try:
            for item in self.pages(path + '?' + query):
                if (
                    not isinstance(item, dict)
                    or not item.get('id')
                    or message_identity(item.get('internetMessageId')) != expected
                ):
                    raise OriginalEmailUnavailable('message_lookup_identity_mismatch')
                candidates.add(str(item['id']))
                if len(candidates) > 1:
                    raise OriginalEmailUnavailable('ambiguous_original_email')
        except (OriginalEmailUnavailable, GraphPageLimit, requests.RequestException):
            raise
        except ValueError as error:
            raise OriginalEmailUnavailable('original_email_lookup_invalid') from error
        if not candidates:
            raise OriginalEmailUnavailable('original_email_not_found_in_recipient_mailbox')
        item_id = next(iter(candidates))
        return recipient.casefold() + '|' + expected + '|' + item_id, path + '/' + quote(
            item_id, safe=''
        )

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
            if (
                len(network_headers) != 1
                or str(network_headers[0]).strip().casefold() != expected_network
            ):
                raise OriginalEmailUnavailable('mime_network_message_id_mismatch')
        # Immutable Graph item ID (requested on every GET) distinguishes later
        # messages that reuse the same RFC Message-ID and survives folder moves.
        return identity, raw

    def alert_window(self, activated, since, through, next_link=None):
        filters = [
            "serviceSource eq 'microsoftDefenderForOffice365'",
            f'lastUpdateDateTime ge {since}',
            f'lastUpdateDateTime lt {through}',
        ]
        if activated:
            filters.append(f'createdDateTime ge {activated}')
        return self.alert_page(filters, next_link)

    def alert_created_window(self, since, through, next_link=None):
        filters = [
            "serviceSource eq 'microsoftDefenderForOffice365'",
            f'createdDateTime ge {since}',
            f'createdDateTime lt {through}',
        ]
        return self.alert_page(filters, next_link)

    def alert_page(self, filters, next_link):
        query = urlencode({'$filter': ' and '.join(filters), '$top': '100'})
        return self.collection_page(
            next_link or '/security/alerts_v2?' + query, '/v1.0/security/alerts_v2'
        )

    def comment_once(self, alert_id, text, marker):
        alert = self.alert(alert_id)
        if alert.get('serviceSource') != MDO or alert.get('id') != alert_id:
            raise ValueError('Unexpected alert ID or service source')
        self._comment_once('/security/alerts_v2/' + quote(alert_id, safe=''), alert, text, marker)

    def reopen_alert(self, alert_id):
        alert = self.request(
            'PATCH',
            '/security/alerts_v2/' + quote(alert_id, safe=''),
            json={'status': 'inProgress'},
        )
        if alert.get('status') != 'inProgress':
            raise RuntimeError('Microsoft Graph did not confirm the new alert status')

    def incident(self, incident_id):
        if not valid_graph_id(incident_id):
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
                if str(incident.get('id')) != incident_id:
                    raise IncidentPending('Unexpected incident ID')
                return incident, seen - {incident_id}
            incident_id = str(incident.get('redirectIncidentId') or '')
        raise ValueError('Too many incident redirects')

    def incident_comment_once(self, incident_id, text, marker):
        incident = self.incident(incident_id)
        if incident.get('status') == 'redirected':
            raise IncidentPending('Incident was redirected before comment delivery')
        self._comment_once(
            '/security/incidents/' + quote(incident_id, safe=''), incident, text, marker
        )

    def _comment_once(self, path, resource, text, marker):
        comments = resource.get('comments') or []
        if any(
            isinstance(item, dict) and marker in str(item.get('comment', '')) for item in comments
        ):
            return
        budget = COMMENT_LIMIT - units(marker) - 1
        if budget < 1:
            raise ValueError('Comment marker exceeds the comment limit')
        body = shorten(text, budget) + '\n' + marker
        self.request(
            'POST',
            path + '/comments',
            json={
                '@odata.type': 'microsoft.graph.security.alertComment',
                'comment': body,
            },
        )

    def update_incident_tags(self, incident_id, tags):
        updated = self.request(
            'PATCH', '/security/incidents/' + quote(incident_id, safe=''), json={'customTags': tags}
        )
        actual = updated.get('customTags')
        if (
            updated.get('id') != incident_id
            or updated.get('status') == 'redirected'
            or not isinstance(actual, list)
            or not all(tag in actual for tag in tags)
        ):
            raise IncidentPending('Graph did not confirm the requested incident tags')
