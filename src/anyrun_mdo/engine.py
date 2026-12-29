"""Persist Sandbox jobs and deliver their results to Defender."""

import logging
import math
import os
import secrets
import time
from datetime import UTC, datetime
from http import HTTPStatus
from uuid import UUID

from .analysis_options import for_artifact
from .api_errors import SandboxAPIError, SubmissionRejected
from .artifacts import Artifact, display_url, evidence_label, fingerprint
from .config import MAX_INPUT_BYTES
from .delivery import record_delivery_error
from .endpoint_indicators import IMPORT_COMMENT, flush_indicator_import
from .formatting import (
    comment_marker,
    get_anyrun_base_domain,
    get_task_url,
    redact_url_queries,
    sanitize_error_text,
)
from .graph import MDO, GraphError
from .incidents import flush_incidents
from .sandbox import (
    ALERT_REOPEN_COMMENT,
    SUBMIT_TIMEOUT_SECONDS,
    RecoveryRequired,
    ReportPending,
    TaskFailed,
    process_analysis,
)
from .sandbox_client import BoundedLinuxConnector, BoundedWindowsConnector
from .store import ACTIVE_WORK, Busy, now, sibling

INTEGRATION_ID = 'MS_MDO:1.0.0'
MAX_ANALYSIS_ATTEMPTS = 10
STEP_SECONDS = 90
REPORT_DELAY = 45
SUBMISSION_MODES = {
    ('original_email', 'file'): 'original_email',
    ('graph_url', 'url'): 'graph_url_v1',
    ('graph_attachment', 'file'): 'graph_attachment_v1',
}
ANALYSIS_TARGETS = {
    'original_email': 'email',
    'graph_url_v1': 'urls',
    'graph_attachment_v1': 'attachments',
}
UNAVAILABLE_JOBS = {'failed', 'recovery_required'}


class RecoveryConflict(ValueError):
    """The job cannot be resumed without risking another submission."""


class InputMismatch(ValueError):
    pass


class CheckpointError(RuntimeError):
    """The worker could not durably save a Sandbox checkpoint."""


class Engine:
    def __init__(self, settings, store, graph=None, connector_factory=None):
        self.settings = settings
        self.store = store
        self.graph = graph
        self.connector_factory = connector_factory

    def job_key(self, source_key, artifact):
        options = for_artifact(self.settings.options, artifact.kind)
        return fingerprint(self.settings.tenant, source_key, artifact.identity(), options)

    def register(
        self,
        source_key,
        artifact,
        alert_ids=(),
        *,
        key=None,
        origin_command=None,
    ):
        mode = SUBMISSION_MODES.get((artifact.purpose, artifact.kind))
        if mode is None:
            raise ValueError('Only original EML and verified Graph objects are supported')
        key = key or self.job_key(source_key, artifact)
        existing = self.store.get(key)
        if existing is None:
            target = {'kind': artifact.kind, 'value': artifact.value}
            if artifact.kind == 'file':
                reference = f'{key}/{secrets.token_hex(32)}/{artifact.digest}'
                target['input_ref'] = self.store.put_input(reference, artifact.content)
            data = {
                'job_id': key,
                'tenant': self.settings.tenant,
                'created_at': now(),
                'updated_at': now(),
                'state': 'queued',
                'attempts': 0,
                'artifact': target,
                'options': for_artifact(self.settings.options, artifact.kind),
                'alert_ids': sorted(set(alert_ids)),
                'messages': {},
                'delivered': [],
                'submission_mode': mode,
            }
            if origin_command:
                data['origin_command'] = origin_command
            if self.store.create(key, data):
                return key
            self.release_input(data)
            existing = self.store.get(key)
        self.link(key, alert_ids, existing=existing)
        return key

    def link(self, key, alert_ids, *, existing=None):
        if existing is None:
            existing = self.store.get(key)
        if not existing or existing['tenant'] != self.settings.tenant:
            raise FileNotFoundError(key)
        if set(alert_ids).issubset(existing['alert_ids']):
            return
        with self.store.job(key) as session:
            state = session.data
            added_alerts = set(alert_ids).difference(state['alert_ids'])
            state['alert_ids'] = sorted(set(state['alert_ids']) | added_alerts)
            if added_alerts and state.get('messages') and state.get('analysis', {}).get('enriched'):
                state.update(state='comments_pending', next_check_at=0)
            session.save()

    def recover(self, key, task_uuid=None):
        """Resume reports for a known task without another paid submission."""
        if task_uuid is not None:
            if not isinstance(task_uuid, str):
                raise ValueError('task_uuid must be a UUID string')
            task_uuid = str(UUID(task_uuid))
        with self.store.job(key) as session:
            state = session.data
            if state['tenant'] != self.settings.tenant:
                raise FileNotFoundError(key)
            analysis = _recover_analysis(state, task_uuid)
            state.update(
                state='retryable',
                analysis=analysis,
                attempts=0,
                work_started_at=now(),
                next_check_at=0,
            )
            state.pop('error', None)
            state.pop('next_analysis_at', None)
            state.pop('failure_pending', None)
            state.get('messages', {}).pop('failure', None)
            session.save()
            return public_status(state)

    def run(self, key):
        with self.store.job(key) as session:
            state = session.data
            if state['tenant'] != self.settings.tenant:
                raise ValueError('Job tenant does not match current configuration')
            timestamp = int(time.time())
            if state.get('next_check_at', 0) > timestamp:
                return public_status(state)
            if state.get('submission_mode') not in ANALYSIS_TARGETS:
                state.update(state='failed', reason='invalid_submission_mode')
                state.pop('next_check_at', None)
                session.save()
                return public_status(state)
            if state.get('failure_pending'):
                self._notify_failure(session)
            elif (
                state['state'] in ACTIVE_WORK['jobs']
                or state['state'] == 'planned'
                or state.get('analysis', {}).get('enriched')
            ):
                self._run_due(session, timestamp)
            return public_status(state)

    def _run_due(self, session, timestamp):
        state = session.data
        analysis = state.get('analysis', {})
        has_uuid = bool(analysis.get('task_uuid'))
        rejected = analysis.get('submission_rejected')
        if rejected and analysis.get('submission_http_status') != HTTPStatus.TOO_MANY_REQUESTS:
            state.update(state='failed', error='ANY.RUN explicitly rejected the saved submission.')
        elif analysis.get('submission_intent') and not has_uuid and not rejected:
            self._mark_uncertain(state)
        elif not self.settings.submit and not has_uuid:
            state['state'] = 'planned'
            state.pop('next_check_at', None)
            session.save()
            return
        elif not analysis.get('enriched') and state.get('next_analysis_at', 0) <= timestamp:
            self._advance(session, timestamp)
        if state.get('analysis', {}).get('task_uuid'):
            self.release_input(state)
        if state['state'] in UNAVAILABLE_JOBS and state.get('alert_ids'):
            self._notify_failure(session)
        else:
            self._deliver(session)

    def _notify_failure(self, session):
        state = session.data
        if not state.get('failure_pending'):
            text = (
                'The submission outcome is unknown. Check the existing task before recovery.'
                if state['state'] == 'recovery_required'
                else 'The analysis could not be completed. Check the connector job status.'
            )
            state['messages']['failure'] = f'ANY.RUN: {text}\nJob: {state["job_id"]}'
            state['failure_pending'] = True
            session.save()
        scheduled = self.flush(session)
        if scheduled is None:
            state.pop('failure_pending')
            state.pop('next_check_at', None)
        else:
            state['next_check_at'] = scheduled
        session.save()

    def _deliver(self, session):
        state = session.data
        analysis = state.get('analysis', {})
        deliveries = (
            flush_indicator_import(self.settings, session),
            self.flush(session),
            flush_incidents(self.settings, self.graph, self.store, session),
        )
        due = [scheduled for scheduled in deliveries if scheduled is not None]
        if analysis.get('enriched'):
            if due:
                state['state'] = 'comments_pending'
            else:
                state['state'] = self._completed_state(state)
                state.pop('error', None)
        elif state['state'] in ACTIVE_WORK['jobs']:
            due.append(state['next_analysis_at'])
        if due:
            state['next_check_at'] = min(due)
        else:
            state.pop('next_check_at', None)
        session.save()

    def _advance(self, session, timestamp):
        state = session.data
        analysis = state.get('analysis', {})
        started = datetime.fromisoformat(state.setdefault('work_started_at', now()))
        job_remaining = self.settings.job_seconds - (datetime.now(UTC) - started).total_seconds()
        if job_remaining <= 0 or state['attempts'] >= MAX_ANALYSIS_ATTEMPTS:
            if analysis.get('verdict') and 'summary' in state.get('messages', {}):
                analysis.update(ioc_error='ioc_retry_limit', enriched=True)
                state['stage'] = 'analysis_completed'
            else:
                state.update(
                    state='failed',
                    error='Job retry/time budget exceeded; saved task UUID was retained.',
                )
            return

        started_at = time.monotonic()
        budget_ends_at = timestamp + math.ceil(job_remaining)
        step_seconds = min(self.settings.work_seconds, STEP_SECONDS, job_remaining)
        deadline = started_at + step_seconds
        try:
            staged_file, submission_deadline = self._load_input(
                state, started_at, step_seconds, job_remaining
            )
        except FileNotFoundError:
            state.update(state='failed', error='Staged file is unavailable before submission.')
            return
        except InputMismatch:
            state.update(state='failed', error='Stored input SHA-256 mismatch before submission.')
            return
        state.update(state='running', next_check_at=timestamp + 120)
        state['attempts'] += 1
        if analysis.get('submission_rejected'):
            state.pop('analysis', None)
        session.save()
        self._analyze(
            session,
            budget_ends_at=budget_ends_at,
            deadline=deadline,
            submission_deadline=submission_deadline,
            staged_file=staged_file,
        )

    def _load_input(self, state, started_at, step_seconds, job_remaining):
        analysis = state.get('analysis', {})
        artifact = state['artifact']
        if artifact['kind'] != 'file' or analysis.get('task_uuid'):
            return None, None
        reference = artifact['input_ref']
        staged_file = Artifact('file', artifact['value'], self.store.input(reference))
        if staged_file.digest != reference.rsplit('/', 1)[-1]:
            raise InputMismatch
        extra = max(0, SUBMIT_TIMEOUT_SECONDS - step_seconds)
        transfer = step_seconds + math.ceil(
            extra * min(len(staged_file.content), MAX_INPUT_BYTES) / MAX_INPUT_BYTES
        )
        return staged_file, started_at + min(transfer, self.settings.work_seconds, job_remaining)

    @staticmethod
    def _checkpoint(session, submission_deadline):
        state = session.data

        def checkpoint(stage, item, messages=None):
            state.update(stage=stage, analysis=item.copy())
            if item.get('task_uuid') and state['artifact']['kind'] == 'url':
                # Once the task exists, recovery only needs its UUID and the display value.
                state['artifact']['value'] = evidence_label(state['artifact'])
            if messages:
                state.setdefault('messages', {}).update(messages)
            if stage == 'submitting_to_anyrun' and submission_deadline is not None:
                seconds_left = submission_deadline - time.monotonic()
                state['next_check_at'] = max(
                    state['next_check_at'], math.ceil(time.time() + seconds_left) + 30
                )
            try:
                session.save()
            except Exception as error:
                raise CheckpointError() from error

        return checkpoint

    def _analyze(
        self,
        session,
        *,
        budget_ends_at,
        deadline,
        submission_deadline,
        staged_file,
    ):
        state = session.data
        try:
            with self.connector(
                session.check,
                deadline,
                submission_deadline=submission_deadline,
                linux='env_os' in state['options'],
            ) as connector:
                process_analysis(
                    state,
                    connector,
                    self._checkpoint(session, submission_deadline),
                    deadline=deadline,
                    staged_file=staged_file,
                    indicator_action=self.settings.defender_indicator_action,
                )
            state['state'] = 'analyzed'
            state.pop('next_analysis_at', None)
            state.pop('progress', None)
        except CheckpointError as error:
            raise error.__cause__ from None
        except ReportPending as pending:
            _defer_report(state, pending, budget_ends_at)
        except RecoveryRequired:
            self._mark_uncertain(state)
        except (SubmissionRejected, TaskFailed) as error:
            state.update(state='failed', error=sanitize_error_text(error, 300))
        except SandboxAPIError as error:
            state['error'] = sanitize_error_text(error, 300)
            if error.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                state.update(
                    state='retryable',
                    next_analysis_at=min(
                        budget_ends_at, int(time.time()) + max(60, error.retry_after)
                    ),
                )
            else:
                state['state'] = 'failed'
        except Exception as error:
            state.update(
                state='retryable',
                error=type(error).__name__ + ': ' + sanitize_error_text(error, 300),
                next_analysis_at=min(budget_ends_at, int(time.time()) + 60),
            )

    @staticmethod
    def _mark_uncertain(state):
        state.update(
            state='recovery_required',
            error='Paid submission outcome is uncertain; restore the existing task UUID.',
        )

    @staticmethod
    def _completed_state(state):
        if state.get('delivery_errors'):
            return 'delivery_failed'
        if state.get('incident_delivery_errors'):
            return 'completed_with_incident_errors'
        analysis = state.get('analysis', {})
        import_state = analysis.get('endpoint_indicator_import', {}).get('state')
        if analysis.get('ioc_error') or import_state in {
            'failed',
            'completed_with_rejections',
            'cancelled_configuration_changed',
        }:
            return 'completed_with_ioc_errors'
        return (
            'completed'
            if state.get('delivered') or state.get('incident_delivered')
            else 'completed_local'
        )

    def release_input(self, state):
        reference = state['artifact'].get('input_ref', '')
        if not reference:
            return
        try:
            self.store.delete_job_input(reference)
        except Exception as error:
            logging.warning('MDO staged input cleanup failed (%s)', type(error).__name__)
            return
        del state['artifact']['input_ref']

    def connector(self, guard, deadline, *, submission_deadline=None, linux=False):
        if self.connector_factory:
            return self.connector_factory(guard, deadline, submission_deadline=submission_deadline)
        key = os.environ.get('ANYRUN_API_KEY', '').strip()
        if not key:
            raise ValueError('ANYRUN_API_KEY is required when submissions are enabled')
        connector = BoundedLinuxConnector if linux else BoundedWindowsConnector
        return connector(
            api_key=key,
            verify_ssl=True,
            root_url=get_anyrun_base_domain(),
            integration=INTEGRATION_ID,
            deadline_monotonic=deadline,
            submission_deadline=submission_deadline,
            guard=guard,
        )

    def _apply_alert_reopen(self, session, alert_id):
        state = session.data
        reopens = state.setdefault('alert_reopens', {})
        previous = reopens.get(alert_id)
        if previous in {'skipped', 'reopened', 'observed_in_progress'}:
            return previous

        # Serialize status changes from different objects in the same alert.
        records = sibling(self.store, 'profiles')
        key = fingerprint('ANYRUN-MDO-alert-reopen', self.settings.tenant, alert_id)
        records.create(key, {'alert_id': alert_id})
        with records.job(key) as record:
            alert = self.graph.alert(alert_id)
            if alert.get('serviceSource') != MDO:
                raise ValueError('Refusing to reopen a non-MDO alert')
            status = alert.get('status')
            if status == 'resolved':
                record.data['job_id'] = state['job_id']
                record.save()
                reopens[alert_id] = 'patch_pending'
                session.save()
                record.check()
                try:
                    self.graph.reopen_alert(alert_id)
                except GraphError as error:
                    if (
                        HTTPStatus.BAD_REQUEST <= error.status < HTTPStatus.INTERNAL_SERVER_ERROR
                        and error.status != HTTPStatus.REQUEST_TIMEOUT
                    ):
                        reopens.pop(alert_id)
                        session.save()
                    raise
                outcome = 'reopened'
            elif (
                status == 'inProgress'
                and previous == 'patch_pending'
                and record.data.get('job_id') == state['job_id']
            ):
                outcome = 'observed_in_progress'
            else:
                outcome = 'skipped'
            reopens[alert_id] = outcome
            session.save()
        return outcome

    def flush(self, session):
        state = session.data
        messages = dict(state.get('messages', {}))
        if not self.settings.comments:
            state['comments_disabled'] = True
            return None
        state.pop('comments_disabled', None)
        if not messages:
            return None
        # Deliver the analysis before status changes and the import receipt.
        for kind in (ALERT_REOPEN_COMMENT, IMPORT_COMMENT):
            if kind in messages:
                messages[kind] = messages.pop(kind)
        timestamp = int(time.time())
        if state.get('delivery_not_before', 0) > timestamp:
            return state['delivery_not_before']
        retries = state.setdefault('delivery_retries', {})
        failures = state.setdefault('delivery_errors', {})
        next_checks = []
        for index, alert_id in enumerate(state['alert_ids']):
            if alert_id in failures:
                continue
            retry = retries.get(alert_id, {})
            if retry.get('next_check_at', 0) > timestamp:
                next_checks.append(retry['next_check_at'])
                continue
            error_status = self._deliver_alert(session, alert_id, messages, next_checks)
            if error_status == HTTPStatus.TOO_MANY_REQUESTS and (
                next_checks or index + 1 < len(state['alert_ids'])
            ):
                return state['delivery_not_before']
        return min(next_checks, default=None)

    def _deliver_alert(self, session, alert_id, messages, next_checks):
        state = session.data
        retries = state['delivery_retries']
        delivered = state['delivered']
        for kind, text in messages.items():
            marker = comment_marker('job', state['job_id'], kind)
            delivery_key = fingerprint(alert_id, marker)
            if delivery_key in delivered:
                continue
            session.check()
            try:
                if kind == ALERT_REOPEN_COMMENT:
                    outcome = self._apply_alert_reopen(session, alert_id)
                    if outcome == 'skipped':
                        continue
                    if outcome == 'reopened':
                        text = (
                            'ANY.RUN changed this alert from Resolved to In progress '
                            f'because the Sandbox verdict was {text}.'
                        )
                    else:
                        text = (
                            'Defender reports this alert is In progress after ANY.RUN '
                            f'requested reopening based on a Sandbox verdict of {text}.'
                        )
                self.graph.comment_once(alert_id, text, marker)
            except Busy:
                raise
            except Exception as error:
                status, scheduled = record_delivery_error(
                    state,
                    alert_id,
                    error,
                    next_checks,
                    target='reopen' if kind == ALERT_REOPEN_COMMENT else 'comment',
                )
                if status == HTTPStatus.TOO_MANY_REQUESTS:
                    state['delivery_not_before'] = scheduled
                return status
            delivered.append(delivery_key)
            session.save()
        retries.pop(alert_id, None)
        return None


def _defer_report(state, pending, budget_ends_at):
    state['attempts'] -= 1
    state.update(
        state=pending.stage,
        stage=pending.stage,
        next_analysis_at=min(
            budget_ends_at, int(time.time()) + max(REPORT_DELAY, pending.retry_after)
        ),
    )
    state.pop('error', None)
    if pending.progress is not None:
        state['progress'] = pending.progress


def _recover_analysis(state, task_uuid):
    analysis = state.get('analysis', {})
    saved_uuid = analysis.get('task_uuid')
    if state.get('submission_mode') not in ANALYSIS_TARGETS or analysis.get('submission_rejected'):
        raise RecoveryConflict('This job does not have a recoverable submission.')
    if saved_uuid and task_uuid and str(saved_uuid).lower() != task_uuid:
        raise RecoveryConflict('The supplied UUID differs from the saved task UUID.')
    if state['state'] == 'recovery_required' and not saved_uuid:
        if not task_uuid or not analysis.get('submission_intent'):
            raise RecoveryConflict('Supply the confirmed ANY.RUN task UUID for this submission.')
        analysis.update(task_uuid=task_uuid, task_url=get_task_url(task_uuid))
        if state['artifact']['kind'] == 'url':
            state['artifact']['value'] = evidence_label(state['artifact'])
    elif state['state'] != 'failed' or not saved_uuid:
        raise RecoveryConflict(
            'Recovery requires an uncertain submission or a failed job with a saved UUID.'
        )
    return analysis


def _comment_delivery(state, alert_id):
    if state.get('comments_disabled') or state['state'] == 'completed_local':
        return {'state': 'local'}
    if failure := state.get('delivery_errors', {}).get(alert_id):
        return {'state': 'failed', **failure}
    if retry := state.get('delivery_retries', {}).get(alert_id):
        return {'state': 'retrying', **retry}

    if _messages_delivered(state, alert_id):
        return {'state': 'delivered'}
    if state['state'] in UNAVAILABLE_JOBS and not state.get('failure_pending'):
        # A later alert can reference an already failed job. Its selection notice
        # is tracked on the alert, and the original job has no delivery scheduled.
        return {'state': 'failed', 'reason': 'comment_not_scheduled'}
    return {'state': 'pending'}


def _messages_delivered(state, alert_id):
    messages = state.get('messages', {})
    terminal = 'failure' if state['state'] in UNAVAILABLE_JOBS else 'summary'
    indicator_import = state.get('analysis', {}).get('endpoint_indicator_import', {})
    if (
        terminal not in messages
        or state['state'] in {'running', 'waiting_for_ioc', 'retryable'}
        or indicator_import.get('state') == 'pending'
    ):
        return False
    delivered = set(state.get('delivered', []))
    for kind in messages:
        if (
            kind == ALERT_REOPEN_COMMENT
            and state.get('alert_reopens', {}).get(alert_id) == 'skipped'
        ):
            continue
        marker = comment_marker('job', state['job_id'], kind)
        if fingerprint(alert_id, marker) not in delivered:
            return False
    return True


def public_status(state, details=False, alert_id=None):
    artifact = state.get('artifact', {})
    analysis = state.get('analysis', {})
    task_url = analysis.get('task_url')
    result = {
        'job_id': state['job_id'],
        'state': state['state'],
        'stage': state.get('stage'),
        'reason': state.get('reason'),
        'submission_mode': state.get('submission_mode'),
        'analysis_target': ANALYSIS_TARGETS.get(state.get('submission_mode')),
        'source_refs': [{'type': 'alert', 'id': key} for key in state.get('alert_ids', [])],
        'alert_ids': state.get('alert_ids', []),
        'result_delivery': 'alert_comments' if state.get('alert_ids') else 'job_status_only',
        'kind': artifact.get('kind'),
        'evidence': evidence_label(artifact),
        'task_uuid': analysis.get('task_uuid'),
        'task_url': display_url(task_url) if isinstance(task_url, str) else None,
        'verdict': analysis.get('verdict'),
        'threat_score': analysis.get('threat_score'),
        'ioc_error': analysis.get('ioc_error'),
        'tags': analysis.get('tags') or None,
        'incident_ids': state.get('incident_ids', {}),
        'incident_delivery_errors': state.get('incident_delivery_errors', {}),
        'incident_retries': state.get('incident_retries', {}),
        'progress': state.get('progress'),
        'error': state.get('error'),
        'attempts': state.get('attempts'),
        'comments_delivered': len(state.get('delivered', [])),
        'next_check_at': state.get('next_check_at'),
    }
    result = {key: value for key, value in result.items() if value is not None}
    if 'endpoint_indicator_import' in analysis:
        result['endpoint_indicator_import'] = {
            key: value
            for key, value in analysis['endpoint_indicator_import'].items()
            if key != 'pending'
        }
    if details:
        messages = state.get('messages', {})
        result['messages'] = (
            {
                kind: redact_url_queries(text)
                for kind, text in messages.items()
                if isinstance(text, str)
            }
            if isinstance(messages, dict)
            else {}
        )
    if alert_id:
        result['comment_delivery'] = _comment_delivery(state, alert_id)
    elif state.get('delivery_errors'):
        result['delivery_errors'] = state['delivery_errors']
    return result
