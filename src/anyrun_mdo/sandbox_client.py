"""Apply the storage lease and request deadlines to the Sandbox SDK."""

import time
from urllib.parse import urlsplit

import aiohttp
from anyrun.connectors.sandbox.operation_systems import LinuxConnector, WindowsConnector

from .api_errors import SandboxAPIError, SandboxTransportError
from .retry import retry_delay
from .sandbox import REQUEST_TIMEOUT_SECONDS, SUBMIT_TIMEOUT_SECONDS, SubmissionNotSent


async def _read_payload(response):
    status = response.status
    retry_after = retry_delay(response.headers.get('Retry-After'))
    success = status in (200, 201, 202)
    try:
        payload = await response.json()
    except (ValueError, aiohttp.ContentTypeError) as error:
        if success:
            raise
        raise SandboxAPIError(
            status, 'Response did not contain a JSON body.', retry_after
        ) from error
    if success:
        return payload
    description = None
    if isinstance(payload, dict):
        description = payload.get('message') or payload.get('description')
    raise SandboxAPIError(status, str(description or 'Request rejected.'), retry_after)


class BoundedRequests:
    def __init__(
        self,
        *args,
        deadline_monotonic=None,
        submission_deadline=None,
        guard=None,
        **kwargs,
    ):
        self.deadline_monotonic = deadline_monotonic
        self.submission_deadline = submission_deadline
        self.guard = guard
        super().__init__(*args, **kwargs)

    def _bounded_timeout(self, method, url, requested):
        submitting = str(method).upper() == 'POST' and urlsplit(url).path.rstrip('/').endswith(
            '/analysis'
        )
        timeout = SUBMIT_TIMEOUT_SECONDS if submitting else REQUEST_TIMEOUT_SECONDS
        deadline = (
            self.submission_deadline
            if submitting and self.submission_deadline is not None
            else self.deadline_monotonic
        )
        if self.guard is not None:
            self.guard()
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error = SubmissionNotSent if submitting else TimeoutError
                raise error('ANY.RUN request deadline expired before sending.')
            timeout = min(timeout, remaining)
        return min(requested or timeout, timeout)

    async def _make_request_async(self, method, url, *args, **kwargs):
        kwargs['request_timeout'] = self._bounded_timeout(
            method, url, kwargs.get('request_timeout')
        )
        # The SDK wraps its HTTP errors. Read the raw response to retain status and Retry-After.
        parse_response = kwargs.pop('parse_response', True)
        try:
            response = await super()._make_request_async(
                method,
                url,
                *args,
                parse_response=False,
                **kwargs,
            )
            if not parse_response:
                return response
            try:
                return await _read_payload(response)
            finally:
                response.release()
        except SandboxAPIError:
            raise
        except Exception as error:
            cause = error
            seen = set()
            while cause is not None and id(cause) not in seen:
                seen.add(id(cause))
                if isinstance(cause, (aiohttp.ClientError, OSError)):
                    raise SandboxTransportError(
                        'ANY.RUN transport failed; request outcome is unknown.'
                    ) from error
                cause = cause.__cause__ or cause.__context__
            raise


class BoundedWindowsConnector(BoundedRequests, WindowsConnector):
    pass


class BoundedLinuxConnector(BoundedRequests, LinuxConnector):
    pass
