"""Sandbox inputs and their durable identities."""

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cached_property
from urllib.parse import urlsplit, urlunsplit

MAX_DOMAIN_LENGTH = 253
MAX_URL_LENGTH = 8192
FIRST_VISIBLE = 33


def valid_graph_id(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,200}', value) is not None


def valid_url(value):
    if (
        not isinstance(value, str)
        or len(value) > MAX_URL_LENGTH
        or any(ord(char) < FIRST_VISIBLE for char in value)
    ):
        return None
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in {'http', 'https'}
            or not parts.hostname
            or parts.username is not None
        ):
            return None
        _ = parts.port  # Accessing the port validates malformed values.
    except ValueError:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ''))


def fingerprint(*values):
    return hashlib.sha256(
        json.dumps(values, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


def display_url(value, *, redact_query=False):
    try:
        parts = urlsplit(value)
    except ValueError:
        return '[invalid URL]'
    query = '[REDACTED]' if redact_query and parts.query else ''
    return urlunsplit((parts.scheme, parts.netloc.rsplit('@', 1)[-1], parts.path, query, ''))


def evidence_label(artifact):
    value = artifact.get('value', '')
    return display_url(value)[:500] if artifact.get('kind') == 'url' else basename(value)


def basename(value):
    name = (
        str(value)
        .replace('\\', '/')
        .rsplit('/', 1)[-1]
        .replace('\x00', '')
        .replace('\r', ' ')
        .replace('\n', ' ')[:180]
    )
    return name or 'attachment.bin'


@dataclass(frozen=True)
class Artifact:
    kind: str
    value: str
    content: bytes | None = None
    purpose: str = 'artifact'
    identity_token: str = ''

    @cached_property
    def digest(self):
        return hashlib.sha256(self.content or b'').hexdigest()

    def identity(self):
        if self.purpose == 'original_email' and self.identity_token:
            # One immutable mailbox item can render with different MIME boundaries.
            return fingerprint(self.purpose, self.identity_token)
        return fingerprint(self.kind, self.value if self.kind == 'url' else self.digest)


def evidence_of_type(alert, evidence_type):
    evidence = alert.get('evidence')
    if not isinstance(evidence, list):
        return []
    return [
        item
        for item in evidence
        if isinstance(item, dict)
        and str(item.get('@odata.type', '')).rsplit('.', 1)[-1] == evidence_type
    ]


def message_evidence(alert):
    return evidence_of_type(alert, 'analyzedMessageEvidence')


def mailbox_reference(target, evidence):
    return fingerprint(
        target,
        evidence.get('recipientEmailAddress'),
        evidence.get('internetMessageId'),
        evidence.get('networkMessageId'),
    )
