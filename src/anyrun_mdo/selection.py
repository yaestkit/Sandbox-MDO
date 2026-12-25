"""Checkpoint object discovery for one Defender alert request."""

import math
import time
from http import HTTPStatus

from requests import RequestException

from .artifacts import (
    Artifact,
    evidence_label,
    fingerprint,
    mailbox_reference,
    message_evidence,
)
from .config import MAX_INPUT_BYTES
from .engine import UNAVAILABLE_JOBS
from .formatting import COMMENT_TEXT_LIMIT, analysis_tag_block, report_link, shorten, units
from .graph import (
    RETRIEVAL_ERRORS,
    GraphError,
    GraphPageLimit,
    OriginalEmailUnavailable,
    ResponseTooLarge,
)
from .objects import select_objects
from .store import ACTIVE_WORK, Busy

PENDING_MAIL = {
    'original_email_empty',
    'original_email_not_found_in_recipient_mailbox',
    'source_not_found',
}
UNDELIVERED_MAIL = {
    'email_quarantined': (
        'Defender quarantined the email. No copy was found in the recipient mailbox.'
    ),
    'email_blocked': 'Defender blocked delivery. No copy was found in the recipient mailbox.',
    'email_delivery_failed': 'Delivery failed. No copy was found in the recipient mailbox.',
    'email_dropped': 'The message was dropped. No copy was found in the recipient mailbox.',
}
SELECTION_WARNINGS = {
    **UNDELIVERED_MAIL,
    'graph_page_limit': 'Graph page limit reached. Some objects could not be verified.',
    'attachment_name_missing': 'An attachment without a file name was skipped.',
    'attachment_name_invalid': 'An attachment with an invalid file name was skipped.',
    'mail_direction_unavailable': 'A message was skipped because its direction was unavailable.',
    'url_userinfo_skipped': 'A URL with embedded credentials or a username was skipped.',
}
MAIL_FAILURE_TEXT = {
    **SELECTION_WARNINGS,
    'original_email_too_large': (
        f'The original email exceeds the connector limit of 100 MB ({MAX_INPUT_BYTES:,} bytes).'
    ),
    'original_email_empty': 'Microsoft Graph returned an empty original email.',
    'original_email_not_found_in_recipient_mailbox': (
        'The original email could not be found in the recipient mailbox.'
    ),
    'source_not_found': (
        'Microsoft Graph could not find the recipient mailbox or the original email.'
    ),
    'access_denied': 'Microsoft Graph denied access to the recipient mailbox.',
    'graph_request_failed': 'Microsoft Graph could not retrieve the original email.',
    'graph_transport_error': (
        'The connection to Microsoft Graph failed while retrieving the original email.'
    ),
    'source_unavailable_or_invalid': (
        'The connector could not read the original email from the mailbox response.'
    ),
    'original_email_lookup_invalid': (
        'Microsoft Graph returned an invalid response while looking up the original email.'
    ),
    'original_email_invalid_mime': 'The mailbox response could not be read as an email.',
    'mime_message_id_mismatch': 'The returned email did not match the message ID in the alert.',
    'mime_network_message_id_mismatch': (
        'The returned email did not match the network message ID in the alert.'
    ),
    'ambiguous_original_email': 'More than one mailbox item matched the message ID in the alert.',
}
COMMAND_TARGETS = {'urls': 'URLs', 'attachments': 'Attachments', 'original_email': 'Original email'}
COMMAND_NOTICE_TEXT = {
    **MAIL_FAILURE_TEXT,
    'no_urls_found': 'No URLs found in the available evidence.',
    'analyzed_email_identity_unavailable': (
        'Defender did not provide a message ID and recipient for the analyzed email lookup.'
    ),
    'analyzed_email_access_denied': (
        'Microsoft Graph denied access to analyzed emails. Check SecurityAnalyzedMessage.Read.All.'
    ),
    'no_attachments_found': 'No attachments found in the recipient mailbox.',
    'no_analyzed_message_evidence': 'Defender did not provide email evidence.',
    'url_excluded': 'At least one URL matched the configured exclusions.',
    'url_search_limit_reached': (
        'The object limit was reached before the URL search could continue.'
    ),
    'object_limit_reached': 'The object limit was reached.',
    'unsupported_attachment_type': 'At least one attachment type is unsupported.',
    'image_attachment_skipped': 'At least one image attachment was skipped.',
    'empty_attachment': 'At least one attachment was empty or unavailable.',
    'attachment_too_large': 'At least one attachment exceeded the size limit.',
    'existing_job_failed': 'The previous analysis failed. No new task was submitted.',
    'existing_job_recovery_required': (
        'The earlier submission needs recovery. No new task was submitted.'
    ),
    'job_checkpoint_unavailable': 'The saved task could not be found.',
    'job_busy': 'An existing analysis was still busy.',
}


def _undelivered_reason(evidence):
    location = str(evidence.get('deliveryLocation', '')).strip().lower()
    reason = {
        'quarantine': 'email_quarantined',
        'failed': 'email_delivery_failed',
        'dropped': 'email_dropped',
    }.get(location)
    if reason:
        return reason
    if str(evidence.get('deliveryAction', '')).strip().lower() == 'blocked':
        return 'email_blocked'
    return None


def _retrieval_reason(operation, error, status):
    if isinstance(error, OriginalEmailUnavailable):
        return error.reason
    if isinstance(error, GraphPageLimit):
        return 'graph_page_limit'
    if operation == 'original_email':
        if status is None:
            return (
                'graph_transport_error'
                if isinstance(error, RequestException)
                else 'source_unavailable_or_invalid'
            )
        return {
            403: 'access_denied',
            404: 'source_not_found',
            429: 'graph_throttled',
        }.get(status, 'graph_request_failed')
    if isinstance(error, ResponseTooLarge):
        return 'attachment_too_large'
    return f'graph_http_{status}' if status is not None else 'object_retrieval_failed'


class AlertSelection:
    """Track processed items and defer Graph retrieval or cross-alert links separately."""

    def __init__(self, engine, alert_id, state, *, expired, checkpoint):
        self.settings = engine.settings
        self.engine = engine
        self.alert_id = alert_id
        self.expired = expired
        self.manual = bool(state.get('command'))
        self.origin = fingerprint(alert_id, state['command']) if self.manual else None
        self.reused = []
        self.checkpoint = checkpoint
        self.progress = state.setdefault('selection_progress', {})
        self.items = self.progress.setdefault('items', {})
        self.finished = self.progress.setdefault('finished', [])
        self.links = self.progress.setdefault('links', [])
        self.result = state.setdefault('result', {'job_ids': [], 'notices': []})
        self.result['notices'] = [
            note
            for note in self.result['notices']
            if not note.get('pending') and note.get('operation') not in {'job_link', 'existing_job'}
        ]
        self.job_ids = set(self.result['job_ids'])
        self.new_jobs = set()
        self.throttled = False
        self.retry_at = 0

    @property
    def full(self):
        return len(self.job_ids) >= self.settings.max_objects_per_alert

    @property
    def attachment_limit_confirmed(self):
        return self.progress.get('attachment_limit_confirmed', False)

    def note_attachment_limit(self):
        self.progress['attachment_limit_confirmed'] = True
        self.note('attachments', 'object_limit_reached')

    @property
    def pending(self):
        return any(note.get('pending') for note in self.result['notices'])

    def note(self, operation, reason, *, pending=False, retry_after=0, status=None):
        notice = {
            'operation': operation,
            'reason': reason,
            'pending': pending and not self.expired,
        }
        if status is not None:
            notice['http_status'] = status
        if notice not in self.result['notices']:
            self.result['notices'].append(notice)
        if retry_after:
            self.retry_at = max(self.retry_at, math.ceil(time.time() + retry_after))

    def mailbox_error(self, operation, evidence, error):
        # Delivery evidence can predate release. Use it only after a failed mailbox lookup.
        missing = (
            isinstance(error, OriginalEmailUnavailable)
            and error.reason == 'original_email_not_found_in_recipient_mailbox'
        ) or (isinstance(error, GraphError) and error.status == HTTPStatus.NOT_FOUND)
        if missing and (reason := _undelivered_reason(evidence)):
            self.note(operation, reason, status=getattr(error, 'status', None))
            return False
        return self.error(operation, error)

    def error(self, operation, error):
        status = error.status if isinstance(error, GraphError) else None
        transient = (
            isinstance(error, RequestException)
            or status == HTTPStatus.TOO_MANY_REQUESTS
            or (status is not None and status >= HTTPStatus.INTERNAL_SERVER_ERROR)
        )
        retry_after = getattr(error, 'retry_after', 0)
        if status == HTTPStatus.TOO_MANY_REQUESTS or (transient and retry_after):
            self.throttled = True
        missing = status == HTTPStatus.NOT_FOUND or (
            isinstance(error, OriginalEmailUnavailable) and error.reason in PENDING_MAIL
        )
        reason = _retrieval_reason(operation, error, status)
        self.note(
            operation, reason, status=status, pending=transient or missing, retry_after=retry_after
        )
        return transient or missing

    def pending_for(self, operation):
        return any(
            note.get('pending') and note['operation'] == operation
            for note in self.result['notices']
        )

    def retry_links(self):
        for key in self.links.copy():
            try:
                self.engine.link(key, [self.alert_id])
            except Busy:
                self.note('job_link', 'job_busy', pending=True)
            except FileNotFoundError:
                self.links.remove(key)
                self.note('existing_job', 'job_checkpoint_unavailable')
            else:
                self.links.remove(key)
                self.new_jobs.add(key)
                self.checkpoint()

    def register(self, reference, source_key, artifact):
        key = self.engine.job_key(source_key, artifact)
        try:
            self.engine.register(
                source_key,
                artifact,
                [self.alert_id],
                key=key,
                origin_command=self.origin,
            )
        except Busy:
            if key not in self.links:
                self.links.append(key)
            self.note('job_link', 'job_busy', pending=True)
        else:
            was_pending = key in self.links
            if was_pending:
                self.links.remove(key)
            if key not in self.job_ids or was_pending:
                self.new_jobs.add(key)
        self.items[reference] = key
        self.job_ids.add(key)
        self.result['job_ids'] = sorted(self.job_ids)
        self.checkpoint()

    def job_outcome(self, timestamp, *, closing):
        usable = False
        ready = []
        for key in sorted(self.job_ids if closing else self.new_jobs):
            if key in self.links:
                continue
            job = self.engine.store.get(key)
            if job is None:
                self.note('existing_job', 'job_checkpoint_unavailable')
                continue
            if closing and self.manual and job.get('origin_command') != self.origin:
                self.reused.append(_existing_task(job))
            if job['state'] in UNAVAILABLE_JOBS:
                self.note('existing_job', 'existing_job_' + job['state'])
            else:
                usable = True
                if (
                    key in self.new_jobs
                    and job['state'] in ACTIVE_WORK['jobs']
                    and job.get('next_check_at', 0) <= timestamp
                ):
                    ready.append(key)
        return usable, ready

    def notice_text(self):
        visible = [note for note in self.result['notices'] if not note.get('pending')]
        if not visible:
            return None
        if all(note['operation'] == 'original_email' for note in visible):
            lines = sorted(
                {MAIL_FAILURE_TEXT.get(note['reason'], note['reason']) for note in visible}
            )
            statuses = sorted({note['http_status'] for note in visible if 'http_status' in note})
            if statuses:
                lines.append('Microsoft Graph HTTP status: ' + ', '.join(map(str, statuses)))
            title = 'Some emails skipped' if self.job_ids else 'Analysis Not Started'
            text = f'ANY.RUN Sandbox {title}\n\nReason:\n' + '\n'.join(lines)
        else:
            lines = sorted(
                {
                    SELECTION_WARNINGS.get(
                        note['reason'], note['operation'] + ': ' + note['reason']
                    )
                    for note in visible
                }
            )
            text = 'ANY.RUN object selection:\n' + '\n'.join(lines)
        return text


def _existing_task(job):
    item = job.get('analysis', {})
    artifact = job['artifact']
    label = shorten(evidence_label(artifact), 120)
    if job['state'] in UNAVAILABLE_JOBS:
        label += '\n' + COMMAND_NOTICE_TEXT.get(
            'existing_job_' + job['state'], 'Requires attention.'
        )
    if item.get('task_uuid'):
        link = report_link(item['task_uuid'], item.get('task_url'))
        tags = analysis_tag_block(item.get('tags'), 300)
        return f'{label}{tags}\n\n{link}'
    if job['state'] not in UNAVAILABLE_JOBS:
        label += '\nAlready queued.'
    return f'{label}\nJob: {job["job_id"]}'


def reuse_pages(rows):
    header = 'ANY.RUN: Existing tasks. No new submission for these objects.'
    page = header
    for row in rows:
        if units(page + '\n\n' + row) > COMMENT_TEXT_LIMIT:
            yield page
            page = header
        page += '\n\n' + row
    if page != header:
        yield page


def target_labels(targets):
    return ', '.join(
        COMMAND_TARGETS['original_email' if target == 'email' else target] for target in targets
    )


def _command_notice(note):
    operation = COMMAND_TARGETS.get(note['operation'], 'Search')
    status = note.get('http_status')
    text = COMMAND_NOTICE_TEXT.get(note['reason'])
    if text is None:
        text = (
            f'Microsoft Graph returned HTTP {status}.'
            if status
            else 'An object could not be collected.'
        )
    return f'{operation}: {text}'


def _command_failure(reason):
    if reason == 'graph_retry_after_deadline':
        return 'Microsoft Graph throttled the request before the search could finish.'
    if reason.startswith('graph_'):
        return 'The alert could not be retrieved from Microsoft Graph.'
    return COMMAND_NOTICE_TEXT.get(reason, 'The requested objects were unavailable.')


def command_result_text(state, targets, *, has_reuse=False):
    notices = [
        note
        for note in state.get('result', {}).get('notices', [])
        if not note.get('pending')
        and not (has_reuse and note['reason'].startswith('existing_job_'))
    ]
    if not notices and (state['state'] == 'completed' or has_reuse):
        return None

    lines = {_command_notice(note) for note in notices}
    if not lines:
        lines.add(f'{target_labels(targets)}: {_command_failure(state.get("reason", ""))}')

    heading = (
        'ANY.RUN: Search completed with some objects skipped.'
        if state['state'] == 'completed'
        else 'ANY.RUN: No objects were queued for this request.'
    )
    return heading + '\n\n' + '\n'.join(sorted(lines))


def select_alert(engine, alert, state, *, expired, checkpoint):
    result = AlertSelection(engine, alert['id'], state, expired=expired, checkpoint=checkpoint)
    result.retry_links()
    if engine.settings.analysis_targets == ('email',):
        if 'original_email' not in result.finished:
            _select_email(engine.graph, alert, result)
    else:
        select_objects(engine.settings, engine.graph, alert, result)
    return result


def _select_email(graph, alert, result):
    for evidence in message_evidence(alert):
        reference = mailbox_reference('email', evidence)
        if reference in result.items:
            continue
        if result.full:
            result.note('original_email', 'object_limit_reached')
            break
        try:
            identity, raw = _read_email(graph, evidence)
        except RETRIEVAL_ERRORS as error:
            if not result.mailbox_error('original_email', evidence, error):
                result.items[reference] = None
            if result.throttled:
                return
        else:
            artifact = Artifact(
                'file',
                'original-' + fingerprint(identity)[:16] + '.eml',
                raw,
                purpose='original_email',
                identity_token=identity,
            )
            result.register(reference, 'original_email:' + identity, artifact)
    if not result.pending_for('original_email'):
        result.finished.append('original_email')


def _read_email(graph, evidence):
    identity, raw = graph.original_email(evidence)
    if not raw:
        raise OriginalEmailUnavailable('original_email_empty')
    if len(raw) > MAX_INPUT_BYTES:
        raise OriginalEmailUnavailable('original_email_too_large')
    return identity, raw
