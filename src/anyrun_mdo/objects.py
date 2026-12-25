"""Select individual URLs and attachments from alert and mailbox evidence."""

import re
from http import HTTPStatus

from .artifacts import (
    MAX_URL_LENGTH,
    Artifact,
    basename,
    evidence_of_type,
    fingerprint,
    mailbox_reference,
    message_evidence,
    valid_url,
)
from .config import MAX_INPUT_BYTES
from .graph import RETRIEVAL_ERRORS, GraphError

SPACE_CODE = 32


def select_objects(settings, graph, alert, selection):
    if 'attachments' in settings.analysis_targets and 'attachments' not in selection.finished:
        if not selection.attachment_limit_confirmed:
            _select_attachments(graph, alert, selection)
        if not selection.pending_for('attachments'):
            selection.finished.append('attachments')
    if 'urls' in settings.analysis_targets and 'urls' not in selection.finished:
        _select_urls(settings, graph, alert, selection)
        if not selection.pending_for('urls'):
            selection.finished.append('urls')


def _select_attachments(graph, alert, selection):
    messages = message_evidence(alert)
    if not messages:
        selection.note('attachments', 'no_analyzed_message_evidence', pending=True)
        return
    for evidence in messages:
        reference = mailbox_reference('attachment_mailbox', evidence)
        if reference in selection.items:
            continue
        try:
            path, items = graph.mail_attachment_items(evidence)
        except RETRIEVAL_ERRORS as error:
            if not selection.mailbox_error('attachments', evidence, error):
                selection.items[reference] = None
            if selection.throttled:
                return
            continue
        try:
            _read_attachments(graph, path, items, evidence, selection)
        except RETRIEVAL_ERRORS as error:
            selection.error('attachments', error)
        if selection.throttled or selection.attachment_limit_confirmed:
            return


def _read_attachments(graph, path, items, evidence, selection):
    saw_attachment = False
    for item in items:
        saw_attachment = True
        _select_attachment(graph, path, item, selection)
        if selection.throttled or selection.attachment_limit_confirmed:
            return
    if not saw_attachment:
        selection.note(
            'attachments',
            'no_attachments_found',
            pending=selection.manual or bool(evidence.get('attachmentsCount')),
        )


def _attachment_rejection(item):
    if item.get('@odata.type') != '#microsoft.graph.fileAttachment':
        return 'unsupported_attachment_type'
    if str(item.get('contentType', '')).lower().startswith('image/'):
        return 'image_attachment_skipped'
    name = item.get('name')
    if not isinstance(name, str) or not name.strip():
        return 'attachment_name_missing'
    if re.search(r'[/\\\r\n\x00]', name):
        return 'attachment_name_invalid'
    attachment_id = item.get('id')
    if not isinstance(attachment_id, str) or not attachment_id:
        return 'attachment_id_missing'
    size = item.get('size')
    return 'attachment_too_large' if type(size) is int and size > MAX_INPUT_BYTES else None


def _select_attachment(graph, path, item, selection):
    reason = (
        _attachment_rejection(item) if isinstance(item, dict) else 'invalid_attachment_metadata'
    )
    if reason:
        if not selection.full:
            selection.note('attachments', reason)
        return
    attachment_id = item['id']
    reference = fingerprint('attachment', path, attachment_id)
    if reference in selection.items:
        return
    if selection.full:
        selection.note_attachment_limit()
        return
    try:
        content = graph.attachment_bytes(path, attachment_id)
    except RETRIEVAL_ERRORS as error:
        if not selection.error('attachments', error):
            selection.items[reference] = None
        return
    if not content:
        selection.note('attachments', 'empty_attachment', pending=True)
    elif len(content) > MAX_INPUT_BYTES:
        selection.note('attachments', 'attachment_too_large')
    else:
        selection.register(
            reference,
            'graph_attachment',
            Artifact('file', basename(item['name']), content, purpose='graph_attachment'),
        )


def _valid_urls(values, selection):
    urls = set()
    for value in values:
        if url := valid_url(value):
            urls.add(url)
        elif (
            isinstance(value, str)
            and len(value) <= MAX_URL_LENGTH
            and re.match(r'https?://[^/?#]*@', value, re.IGNORECASE)
        ):
            selection.note('urls', 'url_userinfo_skipped')
    return urls


def _analyzed_urls(graph, messages, selection, alert_created_at):
    identities = {}
    for evidence in messages:
        network_id = evidence.get('networkMessageId')
        recipient = evidence.get('recipientEmailAddress')
        if all(
            isinstance(value, str)
            and value.strip()
            and len(value) <= limit
            and all(ord(char) >= SPACE_CODE for char in value)
            for value, limit in ((network_id, 200), (recipient, 320))
        ):
            identity = (network_id.strip(), recipient.strip())
            if not identities.get(identity):
                identities[identity] = evidence.get('receivedDateTime')
    if not identities:
        selection.note('urls', 'analyzed_email_identity_unavailable', pending=True)
        return set()

    urls = set()
    list_cache = {}
    for (network_id, recipient), received_at in sorted(identities.items()):
        try:
            urls.update(
                _valid_urls(
                    graph.analyzed_email_urls(
                        network_id,
                        recipient,
                        received_at,
                        alert_created_at=alert_created_at,
                        list_cache=list_cache,
                    ),
                    selection,
                )
            )
        except RETRIEVAL_ERRORS as error:
            if isinstance(error, GraphError) and error.status == HTTPStatus.FORBIDDEN:
                selection.note('urls', 'analyzed_email_access_denied', status=403)
                break
            selection.error('urls', error)
            if selection.throttled:
                break
    return urls


def _select_urls(settings, graph, alert, selection):
    urls = [item.get('url') for item in evidence_of_type(alert, 'urlEvidence')]
    messages = message_evidence(alert)
    for item in messages:
        if isinstance(item.get('urls'), list):
            urls.extend(item['urls'])

    evidence_urls = _valid_urls(urls, selection)
    evidence_eligible = _queue_urls(settings, selection, evidence_urls)

    if not selection.full and not selection.throttled and (messages or not evidence_urls):
        analyzed_urls = _analyzed_urls(graph, messages, selection, alert.get('createdDateTime'))
        if extra_urls := analyzed_urls - evidence_urls:
            selection.result['url_source'] = (
                'evidence_and_analyzed_emails' if evidence_eligible else 'analyzed_emails'
            )
            _queue_urls(settings, selection, extra_urls)
        if analyzed_urls:
            return
    if not evidence_eligible:
        _note_missing_urls(selection)


def _note_missing_urls(selection):
    if not any(
        note['operation'] == 'urls'
        and note['reason'] not in {'url_excluded', 'url_userinfo_skipped'}
        for note in selection.result['notices']
    ):
        if not selection.full:
            selection.note('urls', 'no_urls_found', pending=True)
        elif selection.manual:
            selection.note('urls', 'url_search_limit_reached')


def _queue_urls(settings, selection, urls):
    eligible = False
    for url in sorted(urls):
        reference = fingerprint('url', url)
        if reference in selection.items:
            eligible = True
            continue
        if any(re.search(pattern, url, re.IGNORECASE) for pattern in settings.url_exclusion_regex):
            selection.note('urls', 'url_excluded')
            continue
        eligible = True
        if selection.full:
            selection.note('urls', 'object_limit_reached')
            break
        selection.register(reference, 'graph_url', Artifact('url', url, purpose='graph_url'))
    return eligible
