"""Scheduled discovery and finite checks of MDO alert evidence."""

import logging
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http import HTTPStatus

from requests import RequestException

from .artifacts import evidence_of_type, fingerprint, message_evidence, valid_graph_id
from .comment_commands import COMMANDS, analysis_commands
from .config import ALERT_FILTER_FIELDS, MAIL_DIRECTIONS
from .engine import Engine, public_status
from .formatting import comment_marker
from .graph import MDO, GraphError
from .retry import delivery_delay
from .selection import (
    UNDELIVERED_MAIL,
    command_result_text,
    reuse_pages,
    select_alert,
    target_labels,
)
from .store import ACTIVE_WORK, has_pending_work, input_path, iso, now

EVIDENCE_RETRY_SECONDS = (60, 120, 240, 480, 600)
EVIDENCE_WINDOW_SECONDS = 1800
COMMAND_SEARCH_DELAYS = (300, 600)
NOTICE_ATTEMPTS = 3
COMMENT_DETAIL_BATCH = 4
COMMENT_DETAIL_ATTEMPTS = 3
COMMENT_RECONCILE_SECONDS = 1800
ORPHAN_INPUT_AGE_SECONDS = 7 * 86400
SELECTION_FIELDS = (
    'analysis_targets',
    'options',
    'max_objects_per_alert',
    'url_exclusion_regex',
)


def _cursor(settings, profile, reconcile):
    comment_mode = settings.trigger_mode == 'comment'
    switched_at = profile.get('trigger_activated_at')
    activation = switched_at or profile['activated_at']
    if comment_mode:
        key = fingerprint('ANYRUN-MDO-comment-cursor', settings.tenant, activation, reconcile)
    elif switched_at:
        key = fingerprint('ANYRUN-MDO-alert-cursor', settings.tenant, switched_at)
    else:
        key = fingerprint('ANYRUN-MDO-alert-cursor', settings.tenant)
    return key, activation


def scan(settings, profile, graph, profiles, alerts, *, reconcile=False):
    key, activation = _cursor(settings, profile, reconcile)
    cursor = profiles.get(key)
    if cursor and cursor.get('next_scan_at', 0) > int(time.time()):
        return []
    if settings.trigger_mode == 'comment':
        other_key, _ = _cursor(settings, profile, not reconcile)
        other = profiles.get(other_key) or {}
        if other.get('graph_pause_until', 0) > int(time.time()):
            return []
    if cursor is None:
        state = {'activation': activation}
        if reconcile:
            state['next_scan_at'] = (
                int(datetime.fromisoformat(activation).timestamp()) + COMMENT_RECONCILE_SECONDS
            )
        else:
            state['watermark'] = activation
        profiles.create(key, state)
    with profiles.job(key) as session:
        cursor = session.data
        timestamp = int(time.time())
        if cursor.get('next_scan_at', 0) > timestamp:
            return []
        if cursor.get('pending_comments'):
            return _read_missing_comments(settings, graph, alerts, session)
        return _scan_page(
            settings, graph, alerts, session, reconcile=reconcile, timestamp=timestamp
        )


def _scan_page(settings, graph, alerts, session, *, reconcile, timestamp):
    cursor = session.data
    page = cursor.get('page')
    if page is None:
        if reconcile:
            start = datetime.now(UTC) - timedelta(hours=settings.lookback_hours)
        else:
            watermark = datetime.fromisoformat(cursor['watermark'])
            start = max(
                watermark - timedelta(minutes=2), datetime.fromisoformat(cursor['activation'])
            )
        page = {'from': iso(start), 'through': now(), 'next_link': None}
    try:
        if reconcile:
            values, next_link = graph.alert_created_window(
                page['from'], page['through'], page['next_link']
            )
        else:
            values, next_link = graph.alert_window(
                None if settings.trigger_mode == 'comment' else cursor['activation'],
                page['from'],
                page['through'],
                page['next_link'],
            )
    except (GraphError, RequestException) as error:
        _pause_scan(cursor, error)
        if isinstance(error, GraphError) and error.status in (400, 410) and page['next_link']:
            cursor.pop('page', None)  # Expired continuation; retry from the committed watermark.
        session.save()
        raise
    if next_link and next_link == page.get('previous_link'):
        cursor.pop('page', None)
        session.save()
        raise ValueError('Graph pagination cycle')
    queued = list(_observe_page(settings, alerts, values, cursor['activation'], page['through']))
    _advance_page(
        cursor,
        page,
        next_link,
        timestamp=timestamp,
        delay=COMMENT_RECONCILE_SECONDS if reconcile else 60 * settings.poll_interval_minutes,
    )
    if settings.trigger_mode == 'comment' and (missing := _missing_comments(cursor, values)):
        cursor['pending_comments'] = {
            'ids': missing,
            'through': page['through'],
            'resume_at': cursor['next_scan_at'],
        }
        cursor['next_scan_at'] = timestamp
    session.save()
    return queued


def _advance_page(cursor, page, next_link, *, timestamp, delay):
    if next_link:
        cursor['page'] = {**page, 'next_link': next_link, 'previous_link': page['next_link']}
        cursor['next_scan_at'] = timestamp
    else:
        cursor.pop('page', None)
        if 'watermark' in cursor:
            cursor['watermark'] = page['through']
        cursor['next_scan_at'] = timestamp - timestamp % 60 + delay


def _pause_scan(cursor, error):
    delay = getattr(error, 'retry_after', 0)
    until = int(time.time()) + max(60, delay)
    cursor['next_scan_at'] = until
    if delay or getattr(error, 'status', None) in {401, 429}:
        cursor['graph_pause_until'] = until


def _missing_comments(cursor, values):
    retries = cursor.get('retry_comments', {})
    missing = {}
    for item in values:
        if not isinstance(item, dict) or item.get('serviceSource') != MDO:
            continue
        key = item.get('id')
        if not valid_graph_id(key):
            continue
        if isinstance(item.get('comments'), list):
            retries.pop(key, None)
        else:
            missing[key] = None
    return list(missing | retries)


def _detail_error(cursor, alert_id, error):
    status = getattr(error, 'status', None)
    if status == HTTPStatus.UNAUTHORIZED:
        logging.error('MDO cannot read alert comments. Check Graph authorization.')
        return True
    pending = cursor['pending_comments']['ids']
    pending.remove(alert_id)
    retries = cursor.setdefault('retry_comments', {})
    attempts = retries.pop(alert_id, 0) + 1
    pause = bool(getattr(error, 'retry_after', 0)) or status == HTTPStatus.TOO_MANY_REQUESTS
    if _retryable(error) and attempts < COMMENT_DETAIL_ATTEMPTS:
        retries[alert_id] = attempts
        # Rotate once after a pause. Further failures wait for a later page.
        if pause and attempts == 1 and pending:
            pending.append(alert_id)
        logging.warning('MDO comment detail deferred (HTTP %s, attempt %s)', status, attempts)
    else:
        logging.error('MDO comment detail skipped for alert %s (HTTP %s)', alert_id, status)
    return pause


def _read_missing_comments(settings, graph, alerts, session):
    cursor = session.data
    pending = cursor['pending_comments']
    queued = []
    for alert_id in pending['ids'][:COMMENT_DETAIL_BATCH]:
        try:
            alert = graph.alert(alert_id)
        except (GraphError, RequestException) as error:
            if _detail_error(cursor, alert_id, error):
                _pause_scan(cursor, error)
                if not pending['ids']:
                    cursor.pop('pending_comments')
                    cursor['next_scan_at'] = max(cursor['next_scan_at'], pending['resume_at'])
                session.save()
                raise
            continue
        pending['ids'].remove(alert_id)
        cursor.get('retry_comments', {}).pop(alert_id, None)
        if isinstance(alert, dict) and alert.get('id') == alert_id:
            queued.extend(
                _observe_page(settings, alerts, [alert], cursor['activation'], pending['through'])
            )
    if not pending['ids']:
        cursor['next_scan_at'] = pending['resume_at']
        cursor.pop('pending_comments')
    session.save()
    return queued


def _observe_page(settings, alerts, values, activation, through):
    for alert in values:
        if not isinstance(alert, dict) or alert.get('serviceSource') != MDO:
            continue
        if settings.trigger_mode == 'comment':
            for command in analysis_commands(alert, activation, through):
                key = observe(
                    settings, alerts, alert, command=command['id'], targets=command['targets']
                )
                if key:
                    yield key
        elif key := observe(settings, alerts, alert):
            yield key


def observe(settings, store, alert, *, command=None, request=None, targets=None):
    alert_id = alert.get('id')
    if not valid_graph_id(alert_id):
        return None
    tenant = settings.tenant
    if request:
        key = fingerprint('ANYRUN-MDO-explicit-alert', tenant, alert_id, request)
    elif command:
        if targets not in COMMANDS.values():
            return None
        key = fingerprint('ANYRUN-MDO-email-command', tenant, alert_id, command)
    else:
        key = fingerprint('ANYRUN-MDO-alert', tenant, alert_id)
    timestamp = int(time.time())
    state = {
        'alert_id': alert_id,
        'tenant': tenant,
        'state': 'queued',
        'attempts': 0,
        'created_at': now(),
        'expires_at': timestamp + EVIDENCE_WINDOW_SECONDS,
        'next_check_at': timestamp,
        'selection_settings': _selection_settings(settings, targets),
    }
    if command:
        state['command'] = command
    if request:
        state['request'] = request
    if store.create(key, state) or request:
        return key
    if (
        command
        or not message_evidence(alert)
        or not _retry_missing(store.get(key), settings, alert)
    ):
        return None
    with store.job(key) as session:
        current = session.data
        if not _retry_missing(current, settings, alert):
            return None
        current.clear()
        current.update(state)
        session.save()
        return key


def _retry_missing(state, settings, alert):
    if not state or state['state'] != 'skipped' or state.get('result', {}).get('job_ids'):
        return False
    if state.get('reason') == 'mail_direction_unavailable':
        return any(
            _normalized(item.get('antiSpamDirection')) in settings.mail_directions
            for item in message_evidence(alert)
        )
    return state.get('reason') in {'no_analyzed_message_evidence', 'graph_unavailable'}


def _selection_settings(settings, targets=None):
    # Freeze selection inputs. Keep submission and delivery switches live.
    snapshot = {name: getattr(settings, name) for name in (*SELECTION_FIELDS, *ALERT_FILTER_FIELDS)}
    if targets is not None:
        snapshot['analysis_targets'] = targets
    snapshot['options'] = settings.options.copy()
    return snapshot


def _validate_selection_settings(settings, snapshot):
    fields = set(SELECTION_FIELDS)
    if not isinstance(snapshot, dict) or set(snapshot) != fields.union(ALERT_FILTER_FIELDS):
        raise ValueError('Invalid saved selection settings')
    if not isinstance(snapshot['options'], dict):
        raise ValueError('Invalid saved selection settings')
    return replace(settings, **snapshot).validate()


def _normalized(value):
    return value.strip().casefold() if isinstance(value, str) else ''


def _filter_alert(settings, alert):
    for field, allowed in (
        ('title', settings.alert_titles),
        ('severity', settings.alert_severities),
    ):
        if allowed and _normalized(alert.get(field)) not in allowed:
            return alert, 'alert_' + field + '_filtered', False
    if settings.excluded_reporters:
        reports = evidence_of_type(alert, 'submissionMailEvidence')
        if reports and all(
            _normalized(report.get('submitter')) in settings.excluded_reporters
            for report in reports
        ):
            return alert, 'alert_reporter_excluded', False
    if not settings.mail_directions:
        return alert, None, False

    messages = message_evidence(alert)
    matched = [
        item
        for item in messages
        if _normalized(item.get('antiSpamDirection')) in settings.mail_directions
    ]
    unknown = any(
        _normalized(item.get('antiSpamDirection')) not in MAIL_DIRECTIONS for item in messages
    )
    if matched:
        # URL evidence without a message cannot be attributed to an allowed direction.
        return {**alert, 'evidence': matched}, None, unknown
    if not messages or unknown:
        return alert, 'mail_direction_unavailable', True
    return alert, 'mail_direction_filtered', False


def check_alert(settings, graph, alerts, jobs, key):
    with alerts.job(key) as session:
        state = session.data
        timestamp = int(time.time())
        if (
            state['tenant'] != settings.tenant
            or not has_pending_work('alerts', state)
            or state['next_check_at'] > timestamp
        ):
            return []
        if not settings.submit:
            state['next_check_at'] = timestamp + 300
            session.save()
            return []
        if state.get('pending_notice'):
            _deliver_notice(settings, graph, session)
            return []
        try:
            settings = _validate_selection_settings(settings, state.get('selection_settings'))
        except ValueError:
            state.update(state='failed', reason='invalid_selection_settings')
            state.pop('next_check_at', None)
            session.save()
            return []
        ready = _search(settings, graph, jobs, session, timestamp)
        _schedule_notice(settings, state)
        session.save()
        if state.get('pending_notice') and state['next_check_at'] <= int(time.time()):
            _deliver_notice(settings, graph, session)
        return ready


def _search(settings, graph, jobs, session, timestamp):
    state = session.data
    manual = bool(state.get('command'))
    expired = _search_finished(state, timestamp)
    if manual != (settings.trigger_mode == 'comment'):
        state.update(state='skipped', reason='trigger_mode_changed')
        return []
    if expired and state.get('retry_after_at', 0) > timestamp:
        state.update(state='failed', reason='graph_retry_after_deadline')
        return []
    try:
        alert = graph.alert(state['alert_id'])
        if (
            not isinstance(alert, dict)
            or alert.get('id') != state['alert_id']
            or alert.get('serviceSource') != MDO
        ):
            state.update(state='skipped', reason='not_mdo')
            return []
        return _process_evidence(Engine(settings, jobs, graph), session, alert, expired=expired)
    except (GraphError, RequestException) as error:
        status = getattr(error, 'status', None)
        reason = f'graph_http_{status}' if status else 'graph_unavailable'
        timestamp = int(time.time())
        retry_at = timestamp + getattr(error, 'retry_after', 0)
        if expired or status in {400, 401, 403, 404, 410}:
            state.update(state='failed', reason=reason, retry_after_at=retry_at)
        else:
            defer_alert(state, timestamp, reason, retry_at)
        return []


def _schedule_notice(settings, state):
    """Persist the selection and reply together. Retrying a reply never recreates jobs."""
    waiting = state['state'] in ACTIVE_WORK['alerts']
    if not waiting:
        state.pop('next_check_at', None)
        state.pop('selection_progress', None)
        state.pop('selection_settings', None)
    pages = state.pop('notice_pages', [])
    if not settings.comments:
        return
    if state.get('command'):
        _command_pages(settings, state, pages, waiting)
    if pages:
        notice = {'pages': pages, 'index': 0, 'attempts': 0}
        if waiting:
            notice['resume_at'] = state['next_check_at']
        state['pending_notice'] = notice
        state['next_check_at'] = max(int(time.time()), state.get('retry_after_at', 0))
    if not waiting:
        state.pop('acknowledged', None)
        state.pop('retry_after_at', None)


def _command_pages(settings, state, pages, waiting):
    if state.get('reason') in {
        'not_mdo',
        'trigger_mode_changed',
        'graph_http_404',
        'graph_http_410',
    }:
        return
    if not waiting and (
        text := command_result_text(state, settings.analysis_targets, has_reuse=bool(pages))
    ):
        pages.append(text)
    if not state.get('acknowledged') and not pages:
        targets = target_labels(settings.analysis_targets)
        pages.append(f'ANY.RUN: Analysis requested: {targets}.')


def _process_evidence(engine, session, alert, *, expired):
    settings = engine.settings
    state = session.data
    waiting_direction = False
    if not state.get('command'):
        alert, reason, waiting_direction = _filter_alert(settings, alert)
        if reason:
            if waiting_direction and not expired:
                defer_alert(state, int(time.time()), reason)
            else:
                state.update(state='skipped', reason=reason)
            return []

    email_only = settings.analysis_targets == ('email',)
    if email_only and not message_evidence(alert):
        if expired:
            state.update(state='skipped', reason='no_analyzed_message_evidence')
        else:
            defer_alert(state, int(time.time()), 'no_analyzed_message_evidence')
        return []

    result = select_alert(engine, alert, state, expired=expired, checkpoint=session.save)
    if waiting_direction and not result.full:
        # Revisit newly classified messages without resetting the processed items or budget.
        result.finished.clear()
        result.note('direction', 'mail_direction_unavailable', pending=True)
    return _finish_selection(state, result, email_only)


def _finish_selection(state, result, email_only):
    timestamp = int(time.time())
    notices = result.result['notices']
    waiting = result.pending and (not result.full or result.links)
    available, ready = result.job_outcome(timestamp, closing=not waiting)
    if waiting:
        reason = 'awaiting_original_email' if email_only else 'awaiting_objects'
        defer_alert(state, timestamp, reason, result.retry_at)
        return ready

    _close_selection(state, notices, available)
    if result.manual:
        state['notice_pages'] = list(reuse_pages(result.reused))
    elif text := result.notice_text():
        state['notice_pages'] = [text]
    state['retry_after_at'] = (
        max(result.retry_at, timestamp + 60) if result.throttled else result.retry_at
    )
    return ready


def _close_selection(state, notices, available):
    for note in notices:
        note['pending'] = False
    if available:
        state['state'] = 'completed'
        state.pop('reason', None)
        return
    reason = next(
        (note['reason'] for note in notices if note['operation'] == 'existing_job'),
        notices[0]['reason'] if notices else 'no_selected_objects_available',
    )
    skipped = notices and all(n['reason'] in UNDELIVERED_MAIL for n in notices)
    state.update(state='skipped' if skipped else 'failed', reason=reason)


def _notice_marker(settings, state, event):
    if state.get('command'):
        return comment_marker(
            'command', settings.tenant, state['alert_id'], state['command'], event
        )
    return comment_marker(
        'discovery',
        settings.tenant,
        state['alert_id'],
        state.get('request'),
        state['pending_notice']['pages'],
    )


def _deliver_notice(settings, graph, session):
    state = session.data
    notice = state['pending_notice']
    outcome = 'disabled'
    if settings.comments:
        outcome = _post_pages(settings, graph, session, notice)
        if outcome == 'pending':
            session.save()
            return
    state.pop('pending_notice')
    if 'resume_at' in notice:
        state['acknowledged'] = outcome == 'delivered'
        state['next_check_at'] = notice['resume_at']
    else:
        field = 'command_notification' if state.get('command') else 'discovery_notification'
        state[field] = outcome
        state.pop('next_check_at', None)
    session.save()


def _post_pages(settings, graph, session, notice):
    state = session.data
    while notice['index'] < len(notice['pages']):
        index = notice['index']
        event = 'requested' if 'resume_at' in notice else f'result-{index}'
        marker = _notice_marker(settings, state, event)
        session.check()
        try:
            graph.comment_once(state['alert_id'], notice['pages'][index], marker)
        except (GraphError, RequestException, ValueError) as error:
            notice['attempts'] += 1
            if notice['attempts'] >= NOTICE_ATTEMPTS or not _retryable(error):
                return 'failed'
            delay = delivery_delay(notice['attempts'], getattr(error, 'retry_after', 0))
            state['next_check_at'] = int(time.time()) + delay
            return 'pending'
        notice.update(index=index + 1, attempts=0)
        session.save()
    return 'delivered'


def _retryable(error):
    status = getattr(error, 'status', 0)
    return (
        isinstance(error, RequestException)
        or status in {408, 429}
        or status >= HTTPStatus.INTERNAL_SERVER_ERROR
    )


def _search_finished(state, timestamp):
    if state.get('command'):
        return state['attempts'] >= len(COMMAND_SEARCH_DELAYS)
    return timestamp >= state['expires_at']


def defer_alert(state, timestamp, reason, retry_at=0):
    if _search_finished(state, timestamp):
        state.update(state='skipped', reason=reason)
        return
    attempt = state['attempts']
    if state.get('command'):
        due = max(timestamp + COMMAND_SEARCH_DELAYS[attempt], retry_at)
    else:
        delay = EVIDENCE_RETRY_SECONDS[min(attempt, len(EVIDENCE_RETRY_SECONDS) - 1)]
        due = min(state['expires_at'], max(timestamp + delay, retry_at))
    state['retry_after_at'] = retry_at
    state.update(
        state='waiting_for_evidence', reason=reason, attempts=attempt + 1, next_check_at=due
    )


def public_alert(state, jobs):
    result = state.get('result', {})
    response = {
        name: state[name]
        for name in ('alert_id', 'reason', 'attempts', 'created_at', 'updated_at', 'next_check_at')
        if name in state
    }
    response['discovery_state'] = state['state']
    response['source'] = (
        'comment' if state.get('command') else 'dispatch' if state.get('request') else 'alerts'
    )
    if state.get('pending_notice'):
        response['command_notification' if state.get('command') else 'discovery_notification'] = (
            'pending'
        )
    elif 'discovery_notification' in state:
        response['discovery_notification'] = state['discovery_notification']
    elif 'command_notification' in state:
        response['command_notification'] = state['command_notification']
    response['notices'] = [
        {name: note[name] for name in ('reason', 'operation', 'http_status') if name in note}
        for note in result.get('notices', [])
    ]
    if 'url_source' in result:
        response['url_source'] = result['url_source']
    response['jobs'] = []
    for key in result.get('job_ids', []):
        job = jobs.get(key)
        if job and job.get('tenant') == state.get('tenant'):
            response['jobs'].append(public_status(job, alert_id=state['alert_id']))
    return response


def sweep_staged_inputs(settings, profiles, jobs, timestamp):
    """Bound each hourly sweep and preserve any input still needed by its job."""
    cursor_key = fingerprint('ANYRUN-MDO-staged-input-sweep', settings.tenant)
    cursor = profiles.get(cursor_key)
    if cursor and cursor.get('next_scan_at', 0) > timestamp:
        return
    if cursor is None:
        profiles.create(cursor_key, {})
    with profiles.job(cursor_key) as session:
        if session.data.get('next_scan_at', 0) > timestamp:
            return
        items, token = jobs.job_input_page(session.data.get('continuation'))
        for reference, modified in items:
            if modified > timestamp - ORPHAN_INPUT_AGE_SECONDS:
                continue
            try:
                input_path(reference)
            except ValueError:
                continue
            owner = jobs.get(reference.split('/')[0])
            if owner and owner.get('tenant') != settings.tenant:
                continue
            if (
                owner
                and owner.get('artifact', {}).get('input_ref') == reference
                and (owner['state'] in ACTIVE_WORK['jobs'] or owner['state'] == 'planned')
                and not owner.get('analysis', {}).get('task_uuid')
            ):
                continue
            jobs.delete_job_input(reference)
        session.data.update(continuation=token, next_scan_at=timestamp + 3600)
        session.save()
