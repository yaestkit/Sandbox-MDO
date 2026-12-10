"""Scheduled discovery and finite checks of MDO alert evidence."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import logging
import os
import re
import time

from requests import RequestException

from .artifacts import evidence_of_type, fingerprint, message_evidence
from .comment_commands import analysis_commands
from .config import ALERT_FILTER_FIELDS, MAIL_DIRECTIONS, RETIRED_SELECTION_SETTINGS
from .engine import Engine, public_status
from .graph import GraphError, MDO
from .retry import delivery_delay
from .selection import command_result_text, select_alert
from .store import ACTIVE_WORK, has_pending_work, input_path, now, work_tags

EVIDENCE_RETRY_SECONDS = (60, 120, 240, 480, 600)
EVIDENCE_WINDOW_SECONDS = 1800
COMMAND_SEARCH_DELAYS = (300, 600)
COMMAND_NOTICE_ATTEMPTS = 3
COMMENT_RECONCILE_SECONDS = 1800
ORPHAN_INPUT_AGE_SECONDS = 7 * 86400
SELECTION_FIELDS = (
    'analysis_targets', 'options', 'max_objects_per_alert', 'url_exclusion_regex',
)


def iso(value):
    return value.isoformat().replace('+00:00', 'Z')


def scan(settings, profile, graph, profiles, alerts, *, reconcile=False):
    """Checkpoint a Graph page only after its candidates have been persisted."""
    comment_mode = settings.trigger_mode == 'comment'
    switched_at = profile.get('trigger_activated_at')
    activation = switched_at
    if not activation:
        epoch = os.environ.get('MDO_COMMENT_ACTIVATION_EPOCH' if comment_mode else 'MDO_ACTIVATION_EPOCH')
        activation = (iso(datetime.fromtimestamp(int(epoch) / 1000, timezone.utc)) if epoch else
                      profile.get('activated_at') or profile['configured_at'])
    if comment_mode:
        key = fingerprint('ANYRUN-MDO-comment-cursor', settings.tenant, activation, reconcile)
    elif switched_at:
        key = fingerprint('ANYRUN-MDO-alert-cursor', settings.tenant, switched_at)
    else:
        key = fingerprint('ANYRUN-MDO-alert-cursor', settings.tenant)
    cursor = profiles.get(key)
    if cursor and cursor.get('next_scan_at', 0) > int(time.time()):
        return []
    if cursor is None:
        state = {'activation': activation, 'watermark': activation}
        if reconcile:
            state['next_scan_at'] = int(datetime.fromisoformat(activation).timestamp()) + COMMENT_RECONCILE_SECONDS
        profiles.create(key, state)
    with profiles.job(key) as session:
        cursor = session.data
        timestamp = int(time.time())
        if cursor.get('next_scan_at', 0) > timestamp:
            return []
        page = cursor.get('page')
        if page is None:
            watermark = datetime.fromisoformat(cursor['watermark'])
            activated = datetime.fromisoformat(cursor['activation'])
            start = max(watermark - timedelta(minutes=2), activated)
            if reconcile:
                start = datetime.now(timezone.utc) - timedelta(hours=settings.lookback_hours)
            page = {'from': iso(start), 'through': now(), 'next_link': None}
        try:
            if reconcile:
                values, next_link = graph.alert_created_window(page['from'], page['through'], page['next_link'])
            else:
                values, next_link = graph.alert_window(None if comment_mode else cursor['activation'],
                                                        page['from'], page['through'], page['next_link'])
        except (GraphError, RequestException) as error:
            cursor['next_scan_at'] = timestamp + max(60, getattr(error, 'retry_after', 0))
            if isinstance(error, GraphError) and error.status in (400, 410) and page['next_link']:
                cursor.pop('page', None)  # Expired continuation; retry from the committed watermark.
            session.save()
            raise
        if next_link and next_link == page.get('previous_link'):
            cursor.pop('page', None)
            session.save()
            raise ValueError('Graph pagination cycle')
        queued = []
        for alert in values:
            if isinstance(alert, dict) and alert.get('serviceSource') == MDO:
                if comment_mode:
                    for command in analysis_commands(alert, cursor['activation']):
                        key = observe(settings, alerts, alert, command=command['id'],
                                      targets=command['targets'] or settings.analysis_targets)
                        if key:
                            queued.append(key)
                else:
                    key = observe(settings, alerts, alert)
                    if key:
                        queued.append(key)
        if next_link:
            cursor['page'] = {**page, 'next_link': next_link, 'previous_link': page['next_link']}
            cursor['next_scan_at'] = timestamp
        else:
            cursor.pop('page', None)
            delay = COMMENT_RECONCILE_SECONDS if reconcile else 60 * settings.poll_interval_minutes
            cursor.update(watermark=page['through'], next_scan_at=timestamp - timestamp % 60 + delay)
        session.save()
        return queued


def observe(settings, store, alert, *, command=None, request=None, targets=None):
    alert_id = alert.get('id')
    if not isinstance(alert_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,200}', alert_id):
        return
    tenant = settings.tenant
    if request:
        key = fingerprint('ANYRUN-MDO-explicit-alert', tenant, alert_id, request)
    elif command:
        key = fingerprint('ANYRUN-MDO-email-command', tenant, alert_id, command)
    else:
        key = fingerprint('ANYRUN-MDO-alert', tenant, alert_id)
    timestamp = int(time.time())
    state = {
        'alert_id': alert_id, 'tenant': tenant, 'state': 'queued', 'attempts': 0, 'created_at': now(),
        'expires_at': timestamp + EVIDENCE_WINDOW_SECONDS, 'next_check_at': timestamp,
        'selection_settings': _selection_settings(settings, targets),
    }
    if command:
        state['command'] = command
    if request:
        state['request'] = request
    if store.create(key, state):
        return key
    if request:
        return key
    if command:
        return  # Re-discovering the same comment must not restart its search.
    previous = store.get(key)
    legacy_filter_skip = previous and previous.get('state') == 'skipped' and previous.get('reason') == 'alert_filter_changed'
    if not message_evidence(alert) and not legacy_filter_skip:
        return
    if previous and (legacy_filter_skip or previous.get('reason') == 'no_analyzed_message_evidence' or
            previous.get('state') == 'skipped' and previous.get('reason') == 'graph_unavailable'):
        with store.job(key) as session:
            current = session.data
            if (current.get('state') == 'skipped' and current.get('reason') == 'alert_filter_changed') or current.get('reason') == 'no_analyzed_message_evidence' or (
                    current.get('state') == 'skipped' and current.get('reason') == 'graph_unavailable'):
                state['selection_settings'] = current.get('selection_settings', state['selection_settings'])
                current.pop('reason', None)
                current.pop('retry_after_at', None)
                current.pop('selection_progress', None)
                current.update(state)
                session.save()
                return key


def _selection_settings(settings, targets=None):
    # Keep kill switches and delivery options live. Freeze inputs that affect discovery or paid identity.
    snapshot = {
        name: getattr(settings, name)
        for name in (*SELECTION_FIELDS, *ALERT_FILTER_FIELDS)
    }
    if targets is not None:
        snapshot['analysis_targets'] = targets
    snapshot['options'] = settings.options.copy()
    return snapshot


def _request_selection_settings(settings, state, jobs):
    if 'selection_settings' in state:
        saved = state['selection_settings']
        if isinstance(saved, dict) and RETIRED_SELECTION_SETTINGS.intersection(saved):
            return {key: value for key, value in saved.items() if key not in RETIRED_SELECTION_SETTINGS}
        return saved
    snapshot = _selection_settings(settings, state.get('command_targets'))
    for job_id in state.get('result', {}).get('job_ids', []):
        job = jobs.get(job_id)
        if job and 'options' in job:
            snapshot['options'] = job['options']
            if job.get('submission_mode') == 'original_email':
                snapshot['analysis_targets'] = ('email',)
            break
    return snapshot


def _validate_selection_settings(settings, snapshot):
    fields = set(SELECTION_FIELDS)
    if not isinstance(snapshot, dict) or not fields <= set(snapshot) <= fields.union(ALERT_FILTER_FIELDS):
        raise ValueError('Invalid saved selection settings')
    if not isinstance(snapshot['options'], dict):
        raise ValueError('Invalid saved selection settings')
    defaults = dict.fromkeys(ALERT_FILTER_FIELDS, ())
    return replace(settings, **(defaults | snapshot)).validate()


def _normalized(value):
    return value.strip().casefold() if isinstance(value, str) else ''


def _filter_alert(settings, alert):
    for field, allowed in (('title', settings.alert_titles), ('severity', settings.alert_severities)):
        if allowed and _normalized(alert.get(field)) not in allowed:
            return alert, 'alert_' + field + '_filtered', False
    if settings.excluded_reporters:
        reports = evidence_of_type(alert, 'submissionMailEvidence')
        if reports and all(_normalized(report.get('submitter')) in settings.excluded_reporters for report in reports):
            return alert, 'alert_reporter_excluded', False
    if not settings.mail_directions:
        return alert, None, False

    messages = message_evidence(alert)
    matched = [item for item in messages
               if _normalized(item.get('antiSpamDirection')) in settings.mail_directions]
    if matched:
        # Retain only evidence that can be tied to a message with an allowed direction.
        return {**alert, 'evidence': matched}, None, False
    if not messages or any(_normalized(item.get('antiSpamDirection')) not in MAIL_DIRECTIONS for item in messages):
        return alert, 'mail_direction_unavailable', True
    return alert, 'mail_direction_filtered', False


def check_alert(settings, graph, alerts, jobs, key):
    with alerts.job(key) as session:
        state = session.data
        timestamp = int(time.time())
        if (state['tenant'] != settings.tenant or not has_pending_work('alerts', state)
                or state['next_check_at'] > timestamp):
            return []
        if not settings.submit:
            state['next_check_at'] = timestamp + 300
            session.save()
            return []
        if state.get('command_notice'):
            _deliver_command_notice(settings, graph, session)
            return []
        alert_id = state['alert_id']
        snapshot = _request_selection_settings(settings, state, jobs)
        try:
            settings = _validate_selection_settings(settings, snapshot)
        except ValueError:
            state.update(state='failed', reason='invalid_selection_settings')
            state.pop('next_check_at', None)
            session.save()
            return []
        if state.get('selection_settings') != snapshot:
            state['selection_settings'] = snapshot
            session.save()
        manual = bool(state.get('command'))
        expired = _search_finished(state, timestamp)
        ready = []
        if manual != (settings.trigger_mode == 'comment'):
            state.update(state='skipped', reason='trigger_mode_changed')
        elif expired and state.get('retry_after_at', 0) > timestamp:
            state.update(state='failed', reason='graph_retry_after_deadline')
        else:
            try:
                alert = graph.alert(alert_id)
                if not isinstance(alert, dict) or alert.get('id') != alert_id or alert.get('serviceSource') != MDO:
                    state.update(state='skipped', reason='not_mdo')
                else:
                    ready = _process_evidence(settings, graph, jobs, session, alert, expired)
            except (GraphError, RequestException) as error:
                if isinstance(error, GraphError) and error.status in (400, 401, 403):
                    state.update(state='failed', reason=f'graph_http_{error.status}')
                else:
                    reason = f'graph_http_{error.status}' if isinstance(error, GraphError) else 'graph_unavailable'
                    if expired:
                        state.update(state='failed', reason=reason)
                        if manual:
                            state['retry_after_at'] = int(time.time()) + getattr(error, 'retry_after', 0)
                    else:
                        timestamp = int(time.time())
                        defer_alert(state, timestamp, reason, timestamp + getattr(error, 'retry_after', 0))
        if manual and settings.comments and state['state'] not in ACTIVE_WORK['alerts'] and state.get('reason') not in {
            'not_mdo', 'trigger_mode_changed',
        }:
            text = command_result_text(state, settings.analysis_targets)
            if text:
                state['command_notice'] = {'text': text, 'attempts': 0}
                state['next_check_at'] = max(int(time.time()), state.get('retry_after_at', 0))
        session.save()
        if state.get('command_notice') and state['next_check_at'] <= int(time.time()):
            _deliver_command_notice(settings, graph, session)
        return ready


def _process_evidence(settings, graph, jobs, session, alert, expired):
    state = session.data
    manual = bool(state.get('command'))
    if manual:
        # Manual commands use the entire alert.
        settings = replace(settings, **dict.fromkeys(ALERT_FILTER_FIELDS, ()))
        if not state.get('attempts'):
            targets = ', '.join(settings.analysis_targets)
            command_comment(settings, graph, state, f'ANY.RUN: Analysis requested: {targets}.', 'requested')
    else:
        alert, reason, pending = _filter_alert(settings, alert)
        if reason:
            if pending and not expired:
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

    result = select_alert(settings, graph, Engine(settings, jobs, graph), alert, state,
                          expired=expired, checkpoint=session.save)
    timestamp = int(time.time())
    notices = result.result['notices']
    capped = not email_only and result.full
    waiting = not expired and result.pending and (not capped or result.links)
    available, ready = result.job_outcome(timestamp, closing=not waiting)
    if waiting:
        retry_at = max((note.get('retry_at', 0) for note in notices), default=0)
        reason = 'awaiting_original_email' if email_only else 'awaiting_objects'
        defer_alert(state, timestamp, reason, retry_at)
        return ready

    for note in notices:
        note['pending'] = False
    if available:
        state['state'] = 'completed'
        state.pop('reason', None)
    else:
        reason = next(
            (note['reason'] for note in notices if note.get('operation') == 'existing_job'),
            notices[0]['reason'] if notices else 'no_selected_objects_available',
        )
        state.update(state='failed', reason=reason)
    if manual:
        state['retry_after_at'] = max(
            (note.get('retry_at', 0) for note in notices),
            default=0,
        )
        if result.throttled:
            state['retry_after_at'] = max(state['retry_after_at'], timestamp + 60)
    else:
        session.save()
        result.post_notices()
    return ready


def command_comment(settings, graph, state, text, event):
    if settings.comments:
        try:
            graph.comment_once(state['alert_id'], text, _command_marker(settings, state, event))
        except (GraphError, RequestException, ValueError) as error:
            logging.warning('MDO command acknowledgement could not be posted (%s)', type(error).__name__)


def _command_marker(settings, state, event):
    marker = fingerprint(settings.tenant, state['alert_id'], state['command'], event)
    return '[ANYRUN-MDO-COMMAND:' + marker + ']'


def _deliver_command_notice(settings, graph, session):
    state = session.data
    notice = state['command_notice']
    if settings.comments:
        try:
            graph.comment_once(state['alert_id'], notice['text'], _command_marker(settings, state, 'search-result'))
        except (GraphError, RequestException, ValueError) as error:
            attempts = notice['attempts'] + 1
            status = error.status if isinstance(error, GraphError) else None
            retryable = isinstance(error, RequestException) or status == 429 or (status is not None and status >= 500)
            if retryable and attempts < COMMAND_NOTICE_ATTEMPTS:
                notice['attempts'] = attempts
                state['next_check_at'] = int(time.time()) + delivery_delay(attempts, getattr(error, 'retry_after', 0))
                session.save()
                return
            state['command_notification'] = 'failed'
        else:
            state['command_notification'] = 'delivered'
    else:
        state['command_notification'] = 'disabled'
    state.pop('command_notice')
    state.pop('next_check_at', None)
    session.save()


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
    state.update(state='waiting_for_evidence', reason=reason, attempts=attempt + 1,
                 next_check_at=due)


def public_alert(state, jobs):
    result = state.get('result', {})
    response = {name: state[name] for name in ('alert_id', 'reason', 'attempts',
                'created_at', 'updated_at', 'next_check_at') if name in state}
    response['discovery_state'] = state['state']
    response['source'] = 'comment' if state.get('command') else 'dispatch' if state.get('request') else 'alerts'
    if state.get('command_notice'):
        response['command_notification'] = 'pending'
    elif 'command_notification' in state:
        response['command_notification'] = state['command_notification']
    response['notices'] = [{name: note[name] for name in ('reason', 'operation', 'http_status') if name in note}
                           for note in result.get('notices', [])]
    if 'url_source' in result:
        response['url_source'] = result['url_source']
    if 'url_lookup' in result:
        response['url_lookup'] = result['url_lookup']
    response['jobs'] = []
    for key in result.get('job_ids', []):
        job = jobs.get(key)
        if job:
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
                path = input_path(reference)
            except ValueError:
                continue
            if not path.startswith('inputs/jobs/'):
                continue
            owner = jobs.get(reference.split('/')[0])
            if owner and owner.get('tenant') != settings.tenant:
                continue
            if (owner and owner.get('artifact', {}).get('input_ref') == reference
                    and (owner['state'] in ACTIVE_WORK['jobs'] or owner['state'] == 'planned')
                    and not owner.get('analysis', {}).get('task_uuid')):
                continue
            jobs.delete_job_input(reference)
        session.data.update(continuation=token, next_scan_at=timestamp + 3600)
        session.save()


def index_previous_jobs(settings, profiles, jobs):
    """Index pre-upgrade unfinished jobs once; keep their keys and UUIDs."""
    key = fingerprint('ANYRUN-MDO-work-index-v1', settings.tenant)
    marker = profiles.get(key)
    if marker and marker.get('done'):
        return
    if marker is None:
        profiles.create(key, {})
    with profiles.job(key) as session:
        keys, token = jobs.page_ids(session.data.get('continuation'))
        for job_id in keys:
            job = jobs.get(job_id)
            if job and (work_tags('jobs', job) or job.get('state') == 'planned'):
                with jobs.job(job_id) as job:
                    job.save()
        session.data.update(done=token is None, continuation=token)
        session.save()
