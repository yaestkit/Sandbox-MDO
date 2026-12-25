"""Text prepared for Defender comments and status responses."""

import base64
import os
import re

from .artifacts import MAX_DOMAIN_LENGTH, display_url, fingerprint

COMMENT_LIMIT = 1000
COMMENT_TEXT_LIMIT = COMMENT_LIMIT - 32
MIN_EVIDENCE_SPACE = 120
MAX_REPORT_URL = 320
ABSOLUTE_URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
BARE_QUERY_PATTERN = re.compile(r'\?(?=[A-Za-z0-9_.~%-]+=)[^\s<>"\']+', re.IGNORECASE)
SECRET_ASSIGNMENT_PATTERN = re.compile(
    r'(?i)(["\']?\b(?:accountkey|sharedaccesssignature|password|clientsecret|'
    r'client_secret|api[_-]?key|access_token|refresh_token|sig|skoid|sktid)["\']?'
    r'\s*[:=]\s*["\']?)[^"\'\s,;}]+'
)
AUTHORIZATION_PATTERN = re.compile(r'(?i)\bauthorization\s*[:=]\s*(?:bearer\s+)?[^\s,;}\]]+')
BEARER_PATTERN = re.compile(r'(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+')

IOC_HEADING = 'Detected IOCs:'


def get_anyrun_base_domain() -> str:
    """Use the bare domain expected by the ANY.RUN SDK."""
    domain = os.environ.get('ANYRUN_BASE_DOMAIN', 'any.run').strip().lower()
    if len(domain) > MAX_DOMAIN_LENGTH or not re.fullmatch(
        r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', domain
    ):
        raise ValueError('ANYRUN_BASE_DOMAIN must be a bare domain such as any.run.')
    return domain


def get_task_url(task_uuid: str) -> str:
    return f'https://app.{get_anyrun_base_domain()}/tasks/{task_uuid}'


def sanitize_error_text(value: object, limit: int = 500) -> str:
    """Remove credentials and URL query values before exposing an error."""
    text = redact_url_queries(' '.join(str(value).split()))
    text = SECRET_ASSIGNMENT_PATTERN.sub(r'\1[REDACTED]', text)
    text = AUTHORIZATION_PATTERN.sub('authorization=[REDACTED]', text)
    text = BEARER_PATTERN.sub('Bearer [REDACTED]', text)
    return text[:limit] or 'unspecified error'


def redact_url_queries(text: str) -> str:
    """Redact URL parameters without changing line breaks in saved comments."""
    text = ABSOLUTE_URL_PATTERN.sub(_redact_absolute_url, text)
    return BARE_QUERY_PATTERN.sub('?[REDACTED]', text)


def _redact_absolute_url(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    # A closing bracket in the redaction marker belongs to the URL.
    head, marker, tail = raw_url.partition('?[REDACTED]')
    url = head + marker if marker and not tail.strip('.,;)]}') else raw_url.rstrip('.,;)]}')
    return display_url(url, redact_query=True) + raw_url[len(url) :]


def comment_marker(*identity: object) -> str:
    digest = bytes.fromhex(fingerprint(*identity))[:16]
    token = base64.urlsafe_b64encode(digest).decode().rstrip('=')
    return f'[AR:{token}]'


def units(text: str) -> int:
    return len(text.encode('utf-16-le')) // 2


def shorten(text: str, budget: int) -> str:
    if budget <= 0:
        return ''
    if units(text) <= budget:
        return text
    data = text.encode('utf-16-le')[: 2 * max(0, budget - 1)]
    return data.decode('utf-16-le', errors='ignore') + '…'


def report_link(task_uuid: str, candidate: str | None = None) -> str:
    if isinstance(candidate, str) and candidate.startswith(
        f'https://app.{get_anyrun_base_domain()}/'
    ):
        url = display_url(candidate)
        if units(url) <= MAX_REPORT_URL and not any(char.isspace() for char in url):
            return url
    return get_task_url(task_uuid)


def generate_task_uuid_comment(evidence: str, task_uuid: str) -> str:
    return (
        'ANY.RUN Sandbox Analysis Started\n\n'
        f'Evidence:\n{shorten(evidence, 350)}\n\n'
        f'Link to interactive task:\n{get_task_url(task_uuid)}'
    )


def analysis_tag_block(tags: list[str] | None, budget: int) -> str:
    if not tags:
        return ''
    header = '\n\nTags:\n'
    remaining = budget - units(header)
    selected = []
    for tag in tags:
        size = units(tag) + (2 if selected else 0)
        if size > remaining:
            break
        selected.append(tag)
        remaining -= size
    if not selected:
        return ''
    suffix = ', …' if len(selected) < len(tags) and remaining >= units(', …') else ''
    return header + ', '.join(selected) + suffix


def generate_analysis_summary_comment(
    evidence: str,
    verdict: str,
    score: int | float | None,
    task_url: str,
    *,
    tags: list[str] | None = None,
) -> str:
    details = f'\n\nVerdict:\n{shorten(str(verdict), 64)}'
    if score is not None:
        details += f'\n\nThreat score:\n{shorten(str(score), 24)}'
    link = f'\n\nLink to interactive report:\n{task_url}'
    header = 'ANY.RUN analysis of Evidence results:\n\nEvidence:\n'
    # Leave room for the incident's source alert ID as well as the Graph marker.
    room = COMMENT_TEXT_LIMIT - 220 - units(header + details + link)
    # Reserve room for both the object name and the report tags, even for long URLs.
    evidence_space = min(300, max(MIN_EVIDENCE_SPACE, room // 2))
    tag_block = analysis_tag_block(tags, room - min(units(evidence), evidence_space))
    label = shorten(evidence, min(300, room - units(tag_block)))
    return header + label + details + tag_block + link


def _ioc_row(indicator: dict) -> str:
    kind = sanitize_error_text(indicator.get('type') or 'IOC', 48).upper()
    value = indicator.get('ioc', '')
    if isinstance(value, str) and value.lower().startswith(('http://', 'https://')):
        value = display_url(value)
    value = sanitize_error_text(value, 180)
    level = convert_reputation(indicator.get('reputation'))
    return f'\n\nType: {kind}\nThreat level: {level}\nIOC:\n{value}'


def ioc_comments(indicators: list[dict], limit: int) -> dict[str, str]:
    messages = {}
    batch = []
    size = len(IOC_HEADING)
    for indicator in sorted(indicators, key=lambda item: item['reputation'], reverse=True):
        row = _ioc_row(indicator)
        row_size = units(row)
        if batch and size + row_size > limit:
            kind = 'ioc' if not messages else f'ioc-{len(messages) + 1}'
            messages[kind] = IOC_HEADING + ''.join(batch)
            batch = []
            size = len(IOC_HEADING)
        batch.append(row)
        size += row_size
    if batch:
        kind = 'ioc' if not messages else f'ioc-{len(messages) + 1}'
        messages[kind] = IOC_HEADING + ''.join(batch)
    return messages


def convert_reputation(reputation: int | None) -> str:
    return {0: 'No info', 1: 'Suspicious', 2: 'Malicious'}.get(reputation, 'Unknown')


def clear_indicators(indicators: list[dict] | None) -> list[dict]:
    return [
        item
        for item in (indicators or [])
        if isinstance(item, dict) and item.get('reputation') in (1, 2)
    ]
