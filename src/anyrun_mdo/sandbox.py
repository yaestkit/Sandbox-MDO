"""Submit one object and checkpoint each independently available report."""

import math
import time
from http import HTTPStatus
from uuid import UUID

from .api_errors import SandboxAPIError, SandboxTransportError, SubmissionRejected
from .artifacts import basename, evidence_label
from .endpoint_indicators import plan_indicator_import
from .formatting import (
    COMMENT_TEXT_LIMIT,
    clear_indicators,
    generate_analysis_summary_comment,
    generate_task_uuid_comment,
    get_task_url,
    ioc_comments,
    report_link,
    sanitize_error_text,
)

REQUEST_TIMEOUT_SECONDS = 60
SUBMIT_TIMEOUT_SECONDS = 300
EXPLICIT_REJECTIONS = {400, 401, 403, 413, 422, 429}
ALERT_REOPEN_COMMENT = 'status_reopened'
REOPEN_VERDICTS = {'malicious', 'malicious activity', 'suspicious', 'suspicious activity'}


class RecoveryRequired(RuntimeError):
    """The submission may have succeeded. Resume it using its confirmed UUID."""


class SubmissionNotSent(TimeoutError):
    """The deadline expired before the transport sent the POST."""


class TaskFailed(RuntimeError):
    """Sandbox reports that the submitted task failed."""


class ReportPending(RuntimeError):
    """Resume a report after its polling delay."""

    def __init__(self, stage, *, retry_after=0, progress=None):
        self.stage = stage
        self.retry_after = retry_after
        self.progress = progress


def process_analysis(
    state,
    connector,
    checkpoint,
    *,
    deadline,
    staged_file,
    indicator_action,
):
    artifact = state['artifact']
    item = dict(state.get('analysis') or {})
    evidence = evidence_label(artifact)
    if not item.get('task_uuid'):
        _submit(state, item, connector, checkpoint, staged_file)
    task_uuid = item['task_uuid']
    if 'started' not in state.get('messages', {}):
        checkpoint(
            'submitted_to_anyrun',
            item,
            {'started': generate_task_uuid_comment(evidence, task_uuid)},
        )
    if not item.get('verdict'):
        _record_verdict(item, connector, deadline)
    if 'summary' not in state.get('messages', {}):
        summary = generate_analysis_summary_comment(
            evidence,
            item['verdict'],
            item.get('threat_score'),
            item['task_url'],
            tags=item.get('tags'),
        )
        messages = {'summary': summary}
        verdict = str(item['verdict']).strip()
        if verdict.casefold() in REOPEN_VERDICTS:
            messages[ALERT_REOPEN_COMMENT] = verdict
        checkpoint('verdict_received', item, messages)

    messages = {}
    try:
        indicators = clear_indicators(
            _read_report(connector, task_uuid, 'ioc', 'waiting_for_ioc', deadline)
        )
    except SandboxAPIError as error:
        item['ioc_error'] = f'sandbox_http_{error.status_code}'
    else:
        item['indicators_count'] = len(indicators)
        messages = ioc_comments(indicators, COMMENT_TEXT_LIMIT)
        delivery = plan_indicator_import(indicator_action, indicators)
        if delivery:
            item['endpoint_indicator_import'] = delivery
    item['enriched'] = True
    checkpoint('analysis_completed', item, messages)


def _submit(state, item, connector, checkpoint, staged_file):
    artifact = state['artifact']
    options = state['options']
    item['submission_intent'] = True
    checkpoint('submitting_to_anyrun', item)
    try:
        if artifact['kind'] == 'file':
            task_uuid = connector.run_file_analysis(
                file_content=staged_file.content, filename=basename(artifact['value']), **options
            )
        else:
            task_uuid = connector.run_url_analysis(obj_url=artifact['value'], **options)
    except SubmissionNotSent:
        checkpoint('submission_deferred', {})
        raise
    except SandboxAPIError as error:
        item['submission_http_status'] = error.status_code
        if error.status_code not in EXPLICIT_REJECTIONS:
            checkpoint('submitting_to_anyrun', item)
            raise RecoveryRequired() from error
        item.update(submission_intent=False, submission_rejected=True)
        checkpoint('submission_rejected', item)
        if error.status_code == HTTPStatus.TOO_MANY_REQUESTS:
            raise
        raise SubmissionRejected(str(error)) from error
    except Exception as error:
        raise RecoveryRequired() from error
    try:
        task_uuid = str(UUID(str(task_uuid)))
    except ValueError as error:
        # A malformed success response does not prove that the paid POST failed.
        raise RecoveryRequired() from error
    item.update(task_uuid=task_uuid, task_url=get_task_url(task_uuid))


def _sandbox_tags(report: dict) -> list[str]:
    """TagsDto contains plain strings or objects with a user-supplied flag."""
    entries = _report_value(report, 'data', 'analysis', 'tags')
    if not isinstance(entries, list):
        return []
    tags = []
    seen = set()
    for entry in entries:
        if isinstance(entry, dict):
            if entry.get('users') is not False:
                continue
            entry = entry.get('tag')
        if not isinstance(entry, str):
            continue
        tag = sanitize_error_text(entry, 120) if entry.strip() else ''
        if tag and tag.casefold() not in seen:
            seen.add(tag.casefold())
            tags.append(tag)
    return tags


def _record_verdict(item, connector, deadline):
    task_uuid = item['task_uuid']
    report = _read_report(connector, task_uuid, 'json', 'waiting_for_verdict', deadline)
    verdict = _report_value(report, 'data', 'analysis', 'scores', 'verdict', 'threatLevelText')
    status = _report_value(report, 'data', 'status')
    if status is None:
        status = _report_value(report, 'data', 'analysis', 'status')
    status_text = str(status).upper()
    if status_text in {'FAILED', '-1'}:
        raise TaskFailed('ANY.RUN analysis reported a failed task.')
    remaining = _remaining_seconds(report)
    if not verdict or status_text not in {'DONE', 'COMPLETED', '100'} or remaining not in (None, 0):
        raise ReportPending(
            'waiting_for_verdict',
            progress={
                'anyrun_task_status': status if isinstance(status, (str, int)) else None,
                'anyrun_seconds_remaining': remaining,
            },
        )
    report_url = _report_value(report, 'data', 'analysis', 'permanentUrl')
    item.update(
        verdict=verdict,
        threat_score=_report_value(report, 'data', 'analysis', 'scores', 'verdict', 'score'),
        task_url=report_link(task_uuid, report_url),
        tags=_sandbox_tags(report),
    )


def _read_report(connector, task_uuid, report_format, stage, deadline):
    if time.monotonic() >= deadline:
        raise ReportPending(stage)
    try:
        return connector.get_analysis_report(task_uuid, report_format=report_format)
    except SandboxAPIError as error:
        if (
            error.status_code in {404, 409, 425, 429}
            or error.status_code >= HTTPStatus.INTERNAL_SERVER_ERROR
        ):
            raise ReportPending(stage, retry_after=error.retry_after) from error
        raise
    except (SandboxTransportError, TimeoutError) as error:
        raise ReportPending(stage) from error


def _remaining_seconds(report):
    for path in (
        ('data', 'remaining'),
        ('data', 'seconds_remaining'),
        ('data', 'analysis', 'remaining'),
    ):
        try:
            value = float(_report_value(report, *path))
        except (ValueError, TypeError):
            continue
        return max(0, value) if math.isfinite(value) else None
    return None


def _report_value(report, *path):
    value = report
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value
