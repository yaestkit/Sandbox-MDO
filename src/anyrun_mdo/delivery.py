"""Record retries for Defender alert and incident updates."""

import time

from .graph import GraphError
from .retry import delivery_delay

MAX_DELIVERY_ATTEMPTS = 8


def record_delivery_error(state, alert_id, error, pending, *, target):
    status = error.status if isinstance(error, GraphError) else None
    rejected = status in {400, 401, 403}
    if target == 'incident':
        # The incident association may still be propagating after the alert appears.
        retries = state['incident_retries']
        failures = state['incident_delivery_errors']
        permanent = rejected or isinstance(error, ValueError)
        reason = 'incident_delivery_rejected' if permanent else 'incident_retry_limit'
    else:
        retries = state['delivery_retries']
        failures = state['delivery_errors']
        permanent = rejected or status in {404, 410}
        if target == 'reopen':
            permanent = permanent or isinstance(error, ValueError)
            reason = 'graph_alert_reopen_rejected' if permanent else 'alert_reopen_retry_limit'
        else:
            reason = 'graph_comment_rejected' if permanent else 'comment_retry_limit'

    attempts = retries.get(alert_id, {}).get('attempts', 0) + 1
    scheduled = int(time.time()) + delivery_delay(attempts, getattr(error, 'retry_after', 0))
    details = {'attempts': attempts, 'http_status': status}
    if permanent or attempts >= MAX_DELIVERY_ATTEMPTS:
        failures[alert_id] = {**details, 'reason': reason}
        retries.pop(alert_id, None)
    else:
        retries[alert_id] = {**details, 'next_check_at': scheduled}
        pending.append(scheduled)
    return status, scheduled
