"""Apply the storage lease and request deadlines to the Sandbox SDK."""

import time
from urllib.parse import urlsplit

import aiohttp
import requests
from anyrun.connectors.sandbox.operation_systems import LinuxConnector, WindowsConnector

from .api_errors import SandboxAPIError, SandboxTransportError
from .retry import retry_delay
from .sandbox import REQUEST_TIMEOUT_SECONDS, SUBMIT_TIMEOUT_SECONDS, SubmissionNotSent


class BoundedRequests:
    def __init__(
        self, *args, deadline_monotonic=None, submission_deadline=None, guard=None, **kwargs,
    ):
        self.deadline_monotonic = deadline_monotonic
        self.submission_deadline = submission_deadline
        self.guard = guard
        super().__init__(*args, **kwargs)

    async def _make_request_async(self, method, url, *args, **kwargs):
        submitting = str(method).upper() == "POST" and urlsplit(url).path.rstrip("/").endswith("/analysis")
        timeout = SUBMIT_TIMEOUT_SECONDS if submitting else REQUEST_TIMEOUT_SECONDS
        deadline = self.submission_deadline if submitting and self.submission_deadline is not None else self.deadline_monotonic
        if self.guard is not None:
            self.guard()
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                error = SubmissionNotSent if submitting else TimeoutError
                raise error("ANY.RUN request deadline expired before sending.")
            timeout = min(timeout, remaining)
        kwargs["request_timeout"] = min(kwargs.get("request_timeout") or timeout, timeout)

        # The SDK wraps its HTTP errors. Read the raw response to retain status and Retry-After.
        parse_response = kwargs.pop("parse_response", True)
        try:
            response = await super()._make_request_async(
                method, url, *args, parse_response=False, **kwargs,
            )
            if not parse_response:
                return response
            status = response.status_code if self._enable_requests else response.status
            retry_after = retry_delay(getattr(response, "headers", {}).get("Retry-After"))
            try:
                payload = response.json() if self._enable_requests else await response.json()
            except (ValueError, aiohttp.ContentTypeError):
                if status not in (200, 201, 202):
                    raise SandboxAPIError(status, "Response did not contain a JSON body.", retry_after)
                raise
            if status not in (200, 201, 202):
                description = (payload.get("message") or payload.get("description")) if isinstance(payload, dict) else None
                raise SandboxAPIError(status, str(description or "Request rejected."), retry_after)
            return payload
        except SandboxAPIError:
            raise
        except Exception as error:
            cause = error
            seen = set()
            while cause is not None and id(cause) not in seen:
                seen.add(id(cause))
                if isinstance(cause, (aiohttp.ClientError, requests.RequestException, OSError, TimeoutError)):
                    raise SandboxTransportError("ANY.RUN transport failed; request outcome is unknown.") from error
                cause = cause.__cause__ or cause.__context__
            raise


class BoundedWindowsConnector(BoundedRequests, WindowsConnector):
    pass


class BoundedLinuxConnector(BoundedRequests, LinuxConnector):
    pass
