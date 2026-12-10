"""Typed Sandbox API outcomes."""


class SandboxAPIError(RuntimeError):
    def __init__(self, status_code: int, description: str, retry_after: int = 0):
        self.status_code = status_code
        self.retry_after = retry_after
        super().__init__(f"ANY.RUN HTTP {status_code}: {description}")


class SandboxTransportError(RuntimeError):
    """The request outcome is unknown."""


class SubmissionRejected(RuntimeError):
    """ANY.RUN explicitly rejected the submission."""
