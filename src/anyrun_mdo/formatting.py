"""Text prepared for Defender comments and status responses."""

from __future__ import annotations

import os
import re

from .artifacts import display_url

ABSOLUTE_URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
BARE_QUERY_PATTERN = re.compile(r'\?(?=[A-Za-z0-9_.~%-]+=)[^\s<>"\']+', re.IGNORECASE)
SECRET_ASSIGNMENT_PATTERN = re.compile(
    r'(?i)(["\']?(?:accountkey|sharedaccesssignature|password|clientsecret|'
    r'client_secret|api[_-]?key|access_token|refresh_token|sig|skoid|sktid)["\']?'
    r'\s*[:=]\s*["\']?)[^"\'\s,;}]+'
)
AUTHORIZATION_PATTERN = re.compile(r"(?i)\bauthorization\s*[:=]\s*(?:bearer\s+)?[^\s,;}\]]+")
BEARER_PATTERN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")

IOC_HEADING = "Detected IOCs:"


def get_anyrun_base_domain() -> str:
    return os.environ.get("ANYRUN_BASE_DOMAIN") or "any.run"


def get_task_url(task_uuid: str) -> str:
    return f"https://app.{get_anyrun_base_domain()}/tasks/{task_uuid}"


def sanitize_error_text(value: object, limit: int = 500) -> str:
    """Remove credentials and URL query values before exposing an error."""
    text = redact_url_queries(" ".join(str(value).split()))
    text = SECRET_ASSIGNMENT_PATTERN.sub(r"\1[REDACTED]", text)
    text = AUTHORIZATION_PATTERN.sub("authorization=[REDACTED]", text)
    text = BEARER_PATTERN.sub("Bearer [REDACTED]", text)
    return text[:limit] or "unspecified error"


def redact_url_queries(text: str) -> str:
    """Redact URL parameters without changing line breaks in saved comments."""
    text = ABSOLUTE_URL_PATTERN.sub(_redact_absolute_url, text)
    return BARE_QUERY_PATTERN.sub("?[REDACTED]", text)


def _redact_absolute_url(match: re.Match[str]) -> str:
    raw_url = match.group(0)
    url = raw_url.rstrip(".,;)]}")
    if url.endswith("?[REDACTED") and raw_url[len(url):].startswith("]"):
        url += "]"
    return display_url(url, redact_query=True) + raw_url[len(url):]


def generate_task_uuid_comment(evidence: str, task_uuid: str) -> str:
    return (
        f"ANY.RUN Sandbox Analysis Started\n\n"
        f"Evidence:\n{evidence}\n\n"
        f"Link to interactive analysis:\n{get_task_url(task_uuid)}"
    )


def generate_analysis_summary_comment(
    evidence: str, verdict: str, score: int | float | None, task_url: str,
) -> str:
    score_section = f"\n\nThreat score:\n{score}" if score is not None else ""
    return (
        f"ANY.RUN analysis of Evidence results:\n\nEvidence:\n{evidence}"
        f"\n\nVerdict:\n{verdict}{score_section}"
        f"\n\nLink to interactive report:\n{task_url}"
    )


def _ioc_row(indicator: dict) -> str:
    kind = sanitize_error_text(indicator.get("type") or "IOC", 48).upper()
    value = sanitize_error_text(indicator.get("ioc", ""), 180)
    level = convert_reputation(indicator.get("reputation"))
    return f"\n\nType: {kind}\nThreat level: {level}\nIOC:\n{value}"


def ioc_comments(indicators: list[dict], limit: int) -> dict[str, str]:
    messages = {}
    batch = []
    size = len(IOC_HEADING)
    for indicator in sorted(indicators, key=lambda item: item["reputation"], reverse=True):
        row = _ioc_row(indicator)
        row_size = len(row.encode("utf-16-le")) // 2
        if batch and size + row_size > limit:
            kind = "ioc" if not messages else f"ioc-{len(messages) + 1}"
            messages[kind] = IOC_HEADING + "".join(batch)
            batch = []
            size = len(IOC_HEADING)
        batch.append(row)
        size += row_size
    if batch:
        kind = "ioc" if not messages else f"ioc-{len(messages) + 1}"
        messages[kind] = IOC_HEADING + "".join(batch)
    return messages


def convert_reputation(reputation: int | None) -> str:
    return {0: "No info", 1: "Suspicious", 2: "Malicious"}.get(reputation, "Unknown")


def clear_indicators(indicators: list[dict] | None) -> list[dict]:
    return [
        item for item in (indicators or [])
        if isinstance(item, dict) and item.get("reputation") in (1, 2)
    ]
