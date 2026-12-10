"""Delay calculations shared by Graph and Sandbox requests."""

from datetime import timezone
from email.utils import parsedate_to_datetime
import math
import time


def retry_delay(value):
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        try:
            target = parsedate_to_datetime(value)
            if target.tzinfo is None:
                target = target.replace(tzinfo=timezone.utc)
            return max(0, math.ceil(target.timestamp() - time.time()))
        except (TypeError, ValueError, OverflowError):
            return 0


def delivery_delay(attempts, retry_after=0):
    return max(min(60 * 2 ** (attempts - 1), 900), retry_after)
