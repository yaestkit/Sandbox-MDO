"""Independent, checkpointed delivery to parent Defender incidents."""

import time
from http import HTTPStatus

from .artifacts import fingerprint
from .delivery import record_delivery_error
from .formatting import comment_marker
from .graph import MDO, IncidentPending
from .store import Busy, sibling

BUSY_RETRY_SECONDS = 120
BUSY_WINDOW_SECONDS = 15 * 60
VERDICT_RANK = {'Analyzed': 0, 'Clean': 1, 'Suspicious': 2, 'Malicious': 3}
VERDICT_TAGS = {'ANY.RUN: ' + label: label for label in VERDICT_RANK}


def verdict_label(verdict):
    value = str(verdict).lower()
    if 'malicious' in value:
        return 'Malicious'
    if 'suspicious' in value:
        return 'Suspicious'
    if value in {'clean', 'safe', 'no threats detected', 'no threats found'}:
        return 'Clean'
    return 'Analyzed'


def merged_tags(current, *labels):
    saved = [VERDICT_TAGS[tag] for tag in current if tag in VERDICT_TAGS]
    highest = max([*labels, *saved], key=VERDICT_RANK.__getitem__, default='Analyzed')
    human = [tag for tag in current if tag not in VERDICT_TAGS]
    return highest, [*human, 'ANY.RUN: ' + highest]


def _incident_tags(incident):
    if incident.get('status') == 'redirected':
        raise IncidentPending()
    tags = incident.get('customTags')
    if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
        raise IncidentPending('Missing or invalid incident tags')
    return tags


def _deliver_tags(graph, record, incident, verdict):
    incident_id = record.data['incident_id']
    latest = graph.incident(incident_id)
    if str(latest.get('id')) != incident_id:
        raise IncidentPending('Unexpected incident ID')
    current = _incident_tags(latest)
    # Either read may be stale. Human tags come only from the last read.
    labels = [record.data.get('highest_verdict', 'Analyzed'), verdict]
    labels.extend(VERDICT_TAGS[tag] for tag in _incident_tags(incident) if tag in VERDICT_TAGS)
    highest, tags = merged_tags(current, *labels)
    if highest != record.data.get('highest_verdict'):
        # Keep the new maximum even if Graph applies the PATCH but the response is lost.
        record.data['highest_verdict'] = highest
        record.save()
    if record.data.get('confirmed_verdict') == highest and VERDICT_TAGS.keys().isdisjoint(current):
        # A stale GET and intentional tag removal look alike. Neither warrants a rewrite.
        return
    if set(tags) != set(current):
        record.check()
        graph.update_incident_tags(incident_id, tags)
    record.data['confirmed_verdict'] = highest


def flush_incidents(settings, graph, jobs, session):
    """Return the next delivery time; never submit or restart a Sandbox task."""
    state = session.data
    analysis = state.get('analysis', {})
    summary = state.get('messages', {}).get('summary')
    task_uuid = analysis.get('task_uuid')
    if not summary or not task_uuid or not (settings.incident_comments or settings.incident_tags):
        return None
    timestamp = int(time.time())
    if state.get('incident_not_before', 0) > timestamp:
        return state['incident_not_before']
    retries = state.setdefault('incident_retries', {})
    errors = state.setdefault('incident_delivery_errors', {})
    delivered = state.setdefault('incident_delivered', [])
    pending = []
    records = sibling(jobs, 'profiles')
    remaining = [
        alert_id
        for alert_id in state.get('alert_ids', [])
        if alert_id not in errors and fingerprint(alert_id, task_uuid) not in delivered
    ]
    for index, alert_id in enumerate(remaining):
        retry = retries.get(alert_id, {})
        if retry.get('next_check_at', 0) > timestamp:
            pending.append(retry['next_check_at'])
            continue
        session.check()
        try:
            incident_id = _post_incident(settings, graph, records, alert_id, state)
            state.setdefault('incident_ids', {})[alert_id] = incident_id
            delivered.append(fingerprint(alert_id, task_uuid))
            retries.pop(alert_id, None)
        except Busy:
            _defer_busy(state, alert_id, timestamp, pending)
        except Exception as error:
            status, scheduled = record_delivery_error(
                state, alert_id, error, pending, target='incident'
            )
            if status == HTTPStatus.TOO_MANY_REQUESTS and (pending or index + 1 < len(remaining)):
                state['incident_not_before'] = scheduled
                session.save()
                return scheduled
        session.save()
    return min(pending, default=None)


def _defer_busy(state, alert_id, timestamp, pending):
    retries = state['incident_retries']
    retry = retries.setdefault(alert_id, {})
    busy_until = retry.setdefault('busy_since', timestamp) + BUSY_WINDOW_SECONDS
    if timestamp >= busy_until:
        state['incident_delivery_errors'][alert_id] = {
            'reason': 'incident_busy_timeout',
            'attempts': retry.get('attempts', 0),
        }
        del retries[alert_id]
        return
    retry['next_check_at'] = min(timestamp + BUSY_RETRY_SECONDS, busy_until)
    pending.append(retry['next_check_at'])


def _post_incident(settings, graph, records, alert_id, state):
    analysis = state['analysis']
    task_uuid = analysis['task_uuid']
    alert = graph.alert(alert_id)
    if alert.get('serviceSource') != MDO:
        raise ValueError('Incident delivery requires an MDO alert')
    source_id = str(alert.get('incidentId') or '')
    if not source_id:
        raise IncidentPending()
    incident, redirects = graph.resolve_incident(source_id)
    incident_id = str(incident['id'])
    record_key = fingerprint('ANYRUN-MDO-incident', settings.tenant, incident_id)
    records.create(record_key, {'incident_id': incident_id, 'delivered': []})
    # Serializes this connector's tag merges and duplicate results for
    # multiple alerts in the same incident. Other apps can still race a
    # Graph PATCH; always merge the current tags immediately before it.
    with records.job(record_key) as record:
        comment_key = fingerprint(task_uuid, 'summary')
        if settings.incident_comments and comment_key not in record.data['delivered']:
            marker = comment_marker('incident', task_uuid, 'summary')
            text = state['messages']['summary'] + '\n\nSource MDO alert: ' + alert_id
            graph.incident_comment_once(incident_id, text, marker)
            record.data['delivered'].append(comment_key)
            record.save()
        tag_key = fingerprint(task_uuid, 'tags', analysis.get('verdict'))
        if settings.incident_tags and tag_key not in record.data['delivered']:
            verdict = verdict_label(analysis.get('verdict'))
            for previous_id in redirects:
                source_key = fingerprint('ANYRUN-MDO-incident', settings.tenant, previous_id)
                source = records.get(source_key) or {}
                verdict = max(
                    verdict, source.get('highest_verdict', 'Analyzed'), key=VERDICT_RANK.__getitem__
                )
            _deliver_tags(graph, record, incident, verdict)
            record.data['delivered'].append(tag_key)
            record.save()
    return incident_id
