"""Independent, checkpointed delivery to parent Defender incidents."""
import copy
import time

from .artifacts import fingerprint
from .graph import GraphError, IncidentPending, MDO
from .retry import delivery_delay
from .store import Busy, NAMESPACES

MAX_ATTEMPTS = 8
BUSY_RETRY_SECONDS = 120
BUSY_WINDOW_SECONDS = 15 * 60


def sibling(store, namespace):
    if namespace not in NAMESPACES:
        raise ValueError('Invalid namespace')
    result = copy.copy(store)
    result.namespace = namespace
    return result


def verdict_label(verdict):
    value = str(verdict).lower()
    if 'malicious' in value:
        return 'Malicious'
    if 'suspicious' in value:
        return 'Suspicious'
    if value in {'clean', 'safe', 'no threats detected', 'no threats found'}:
        return 'Clean'
    return 'Analyzed'


def merged_tags(existing, verdict):
    """Keep human tags and the most severe ANY.RUN verdict already recorded."""
    ranks = {'Analyzed': 0, 'Clean': 1, 'Suspicious': 2, 'Malicious': 3}
    labels = [verdict_label(verdict)]
    owned = {'ANY.RUN: '+label for label in ranks}
    for tag in existing:
        if tag in owned:
            labels.append(tag.removeprefix('ANY.RUN: '))
    chosen = max(labels, key=ranks.__getitem__)
    return list(dict.fromkeys([tag for tag in existing if tag not in owned] + ['ANY.RUN: '+chosen]))


def flush_incidents(settings, graph, jobs, session):
    """Return the next delivery time; never submit or restart a Sandbox task."""
    state = session.data
    analysis = state.get('analysis', {})
    summary = state.get('messages', {}).get('summary')
    if not summary or not (settings.incident_comments or settings.incident_tags):
        return None
    task_uuid = analysis.get('task_uuid')
    if not task_uuid:
        return None
    timestamp = int(time.time())
    if state.get('incident_not_before', 0) > timestamp:
        return state['incident_not_before']
    retries = state.setdefault('incident_retries', {})
    errors = state.setdefault('incident_delivery_errors', {})
    delivered = state.setdefault('incident_delivered', [])
    pending = []
    records = sibling(jobs, 'profiles')
    alert_ids = state.get('alert_ids', [])
    for index, alert_id in enumerate(alert_ids):
        delivery = fingerprint(alert_id, task_uuid)
        if delivery in delivered or alert_id in errors:
            continue
        retry = retries.get(alert_id, {})
        if retry.get('next_check_at', 0) > timestamp:
            pending.append(retry['next_check_at'])
            continue
        session.check()
        try:
            alert = graph.alert(alert_id)
            if alert.get('serviceSource') != MDO:
                raise ValueError('Incident delivery requires an MDO alert')
            incident_id = str(alert.get('incidentId') or '')
            if not incident_id:
                raise IncidentPending()
            incident = graph.resolve_incident(incident_id)
            incident_id = str(incident['id'])
            record_key = fingerprint('ANYRUN-MDO-incident', settings.tenant, incident_id)
            records.create(record_key, {'incident_id': incident_id, 'delivered': []})
            # Serializes this connector's tag merges and duplicate results for
            # multiple alerts in the same incident. Other apps can still race a
            # Graph PATCH; always merge the current tags immediately before it.
            with records.job(record_key) as record:
                comment_key = fingerprint(task_uuid, 'summary')
                if settings.incident_comments and comment_key not in record.data['delivered']:
                    marker = f'[ANYRUN-MDO-TASK:{task_uuid}:summary]'
                    text = summary + '\n\nSource MDO alert: ' + alert_id
                    graph.incident_comment_once(incident_id, text, marker)
                    record.data['delivered'].append(comment_key)
                    record.save()
                tag_key = fingerprint(task_uuid, 'tags', analysis.get('verdict'))
                if settings.incident_tags and tag_key not in record.data['delivered']:
                    current = graph.incident(incident_id)
                    if current.get('status') == 'redirected':
                        raise IncidentPending()
                    old_tags = current.get('customTags') or []
                    if not isinstance(old_tags, list) or any(not isinstance(tag, str) for tag in old_tags):
                        raise ValueError('Invalid incident tag response')
                    tags = merged_tags(old_tags, analysis.get('verdict'))
                    if tags != old_tags:
                        graph.update_incident_tags(incident_id, tags)
                    record.data['delivered'].append(tag_key)
                    record.save()
            state.setdefault('incident_ids', {})[alert_id] = incident_id
            delivered.append(delivery)
            retries.pop(alert_id, None)
            session.save()
        except Busy:
            busy_since = retry.get('busy_since', timestamp)
            busy_until = busy_since + BUSY_WINDOW_SECONDS
            if timestamp >= busy_until:
                errors[alert_id] = {'reason': 'incident_busy_timeout', 'attempts': retry.get('attempts', 0)}
                retries.pop(alert_id, None)
            else:
                scheduled = min(timestamp + BUSY_RETRY_SECONDS, busy_until)
                retries[alert_id] = {**retry, 'busy_since': busy_since, 'next_check_at': scheduled}
                pending.append(scheduled)
            session.save()
        except Exception as error:
            attempts = retry.get('attempts', 0) + 1
            status = error.status if isinstance(error, GraphError) else None
            permanent = status in {400, 401, 403} or isinstance(error, ValueError)
            delay = delivery_delay(attempts, getattr(error, 'retry_after', 0))
            scheduled = int(time.time()) + delay
            if permanent or attempts >= MAX_ATTEMPTS:
                errors[alert_id] = {'reason': 'incident_delivery_rejected' if permanent else 'incident_retry_limit',
                                    'http_status': status, 'attempts': attempts}
                retries.pop(alert_id, None)
            else:
                retries[alert_id] = {'attempts': attempts, 'next_check_at': scheduled, 'http_status': status}
                pending.append(scheduled)
            if status == 429 and (pending or any(
                item not in errors and fingerprint(item, task_uuid) not in delivered
                for item in alert_ids[index + 1:]
            )):
                # Respect the throttle even when this particular alert is terminal.
                state['incident_not_before'] = scheduled
                session.save()
                return scheduled
            session.save()
    return min(pending, default=None)
