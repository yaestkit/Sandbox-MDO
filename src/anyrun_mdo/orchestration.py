"""Store the Logic App profile and dispatch explicit alert requests."""

import json
import os
import uuid
from dataclasses import replace

from .analysis_options import (
    DESIGNER_FIELDS,
    designer_options,
    merge_options,
    validate_profile_vm,
)
from .artifacts import fingerprint, valid_graph_id
from .config import ALERT_FILTER_FIELDS
from .incremental import observe
from .store import from_env, now

MAX_CONFIGURATION_BYTES = 32768
BOOLEAN_FIELDS = {
    'incident_comments',
    'incident_tags',
}
ARRAY_FIELDS = {'analysis_targets', 'url_exclusion_regex', *ALERT_FILTER_FIELDS}
INT_FIELDS = {'poll_interval_minutes', 'lookback_hours', 'max_objects_per_alert'}
FIELDS = BOOLEAN_FIELDS | ARRAY_FIELDS | INT_FIELDS | {'analysis_options', 'trigger_mode'}


class IncompleteProfile(ValueError):
    pass


def configured(base, data, *, saving=False):
    if (
        not isinstance(data, dict)
        or len(json.dumps(data)) > MAX_CONFIGURATION_BYTES
        or set(data) - FIELDS
    ):
        raise ValueError('Unsupported workflow configuration')
    updates = _updates(base, data)
    settings = replace(base, **updates).validate()
    if saving:
        validate_profile_vm(settings.options)
    return settings


def _updates(base, data):
    updates = {'options': base.options.copy()}
    for key, value in data.items():
        if key == 'analysis_options':
            if not isinstance(value, dict):
                raise ValueError('Analysis options must be an object')
            updates['options'] = merge_options(base.options, value)
            continue
        if key == 'trigger_mode':
            if not isinstance(value, str):
                raise ValueError('Launch mode must be alerts (Automatic) or comment (Comment)')
            value = value.strip().lower()
        if key in BOOLEAN_FIELDS and type(value) is not bool:
            raise ValueError('Workflow flags must be boolean')
        if key in ARRAY_FIELDS and not isinstance(value, list):
            raise ValueError('Object settings must be arrays')
        if key in INT_FIELDS and type(value) is not int:
            raise ValueError('Workflow limits must be integers')
        updates[key] = value
    return updates


class Coordinator:
    def __init__(self, base, profiles=None, runs=None, jobs=None):
        self.base = base
        self.profiles = profiles if profiles is not None else from_env('profiles')
        self.runs = runs if runs is not None else from_env('runs')
        self.jobs = jobs if jobs is not None else from_env()
        self.key = fingerprint('ANYRUN-MDO-configuration', base.tenant)

    def _new_profile(self, data):
        settings = configured(self.base, data, saving=True)
        if (
            set(data) != FIELDS
            or set(designer_options(data['analysis_options'])) != DESIGNER_FIELDS
        ):
            raise IncompleteProfile(
                'Send the full configuration including all analysis_options. '
                'Use the configuration object from GET /api/configuration.'
            )
        data = {**data, 'trigger_mode': settings.trigger_mode}
        timestamp = now()
        return {
            'tenant': self.base.tenant,
            'configuration': data,
            'profile_id': fingerprint(data),
            'configured_at': timestamp,
            'activated_at': timestamp,
        }

    def save_configuration(self, data):
        profile = self._new_profile(data)
        if self.profiles.create(self.key, profile):
            return profile
        with self.profiles.job(self.key) as session:
            previous = session.data['configuration']
            if previous != profile['configuration']:
                if previous['trigger_mode'] != profile['configuration']['trigger_mode']:
                    session.data['trigger_activated_at'] = profile['configured_at']
                for field in ('configuration', 'profile_id', 'configured_at'):
                    session.data[field] = profile[field]
                session.save()
            return session.data

    def profile_and_settings(self):
        profile = self.profiles.get(self.key)
        if profile is None and (initial := os.environ.get('MDO_INITIAL_CONFIGURATION')):
            candidate = self._new_profile(json.loads(initial))
            # Only seed a missing profile. A concurrent Designer save takes precedence.
            profile = (
                candidate
                if self.profiles.create(self.key, candidate)
                else self.profiles.get(self.key)
            )
        if not profile or profile.get('tenant') != self.base.tenant:
            raise ValueError('Logic App configuration has not been initialized')
        settings = configured(self.base, profile.get('configuration'))
        return profile, settings

    def enqueue(self, data):
        if (
            not isinstance(data, dict)
            or set(data) - {'operation', 'alert_id'}
            or data.get('operation') != 'alert'
        ):
            raise ValueError('Only explicit alert dispatch is supported')
        alert_id = data.get('alert_id')
        if not valid_graph_id(alert_id):
            raise ValueError('A valid alert ID is required')
        if not self.base.polling or not self.base.submit:
            raise ValueError('Connector processing is disabled')
        profile, settings = self.profile_and_settings()
        if settings.trigger_mode == 'comment':
            raise ValueError('Use an ANYRUN command in Defender alert comments')
        key = fingerprint(self.base.tenant, uuid.uuid4().hex)
        state = {
            'run_id': key,
            'tenant': self.base.tenant,
            'state': 'queued',
            'created_at': now(),
            'profile_id': profile['profile_id'],
            'alert_id': alert_id,
        }
        if not self.runs.create(key, state):
            raise RuntimeError('Unable to save discovery run')
        return state

    def execute(self, key, alerts, profile, settings):
        with self.runs.job(key) as session:
            state = session.data
            if state['tenant'] != self.base.tenant:
                raise ValueError('Run tenant mismatch')
            if state['state'] in {'completed', 'cancelled', 'failed', 'waiting_for_alert'}:
                return state
            if state['profile_id'] != profile['profile_id']:
                reason = 'workflow_configuration_changed'
            elif settings.trigger_mode == 'comment':
                reason = 'trigger_mode_changed'
            elif not settings.polling or not settings.submit:
                reason = 'processing_disabled'
            else:
                alert_key = observe(settings, alerts, {'id': state['alert_id']}, request=key)
                state.update(state='waiting_for_alert', alert_key=alert_key)
                session.save()
                return state
            state.update(state='cancelled', reason=reason)
            session.save()
            return state


def project_alert_run(state, alerts):
    state = {**state, 'attempts': 0}
    if state['state'] != 'waiting_for_alert':
        return state
    alert = alerts.get(state['alert_key'])
    if not alert or alert.get('tenant') != state['tenant']:
        return {**state, 'state': 'failed', 'reason': 'alert_checkpoint_unavailable'}
    result = alert.get('result', {'job_ids': [], 'notices': []})
    phase = alert['state']
    return {
        **state,
        'state': 'failed' if phase == 'skipped' else phase,
        'reason': alert.get('reason'),
        'attempts': alert['attempts'],
        'result': result,
    }
