"""The typed failures of the network layer."""

from __future__ import annotations

from typing import Final

from .limits import CallLimitName, RunLimitName


class DenyHostError(Exception):
    """A call targeted a host on the deny list. Nothing was sent."""

    code: Final = "SERVICE_INDEPENDENCE_VIOLATION"

    def __init__(self, host: str, url: str) -> None:
        super().__init__(f"the host {host} is on the deny list")
        self.host = host
        self.url = url


class UnsupportedTargetError(Exception):
    """The address is not one a run may call: only http(s), and only the
    three purposes."""

    code: Final = "URI_TARGET_FORBIDDEN"

    def __init__(self, url: str, message: str) -> None:
        super().__init__(message)
        self.url = url


class RunLimitError(Exception):
    """A limit of the whole run was reached. No later call of the run can
    succeed either, so the caller stops asking."""

    code: Final = "RUN_LIMIT_REACHED"

    def __init__(self, limit: RunLimitName, value: int) -> None:
        if limit == "run_timeout_ms":
            message = f"the run reached its time limit of {value} ms (limits.run_timeout_ms)"
        elif limit == "max_total_fetch_bytes":
            message = (
                f"the run reached its limit of {value} content bytes (limits.max_total_fetch_bytes)"
            )
        else:
            message = (
                f"the run reached its limit of {value} content requests (limits.max_fetch_attempts)"
            )
        super().__init__(message)
        self.limit: RunLimitName = limit
        self.value = value


class BodyTooLargeError(Exception):
    """The body of an answer is larger than the call accepts. Reading stopped
    there."""

    code: Final = "OUTBOUND_BODY_TOO_LARGE"

    def __init__(self, url: str, limit_bytes: int) -> None:
        super().__init__(f"the answer is larger than {limit_bytes} bytes")
        self.url = url
        self.limit_bytes = limit_bytes


class OutboundTimeoutError(Exception):
    """One call took longer than a limit allows."""

    code: Final = "OUTBOUND_TIMEOUT"

    def __init__(self, limit: CallLimitName, message: str) -> None:
        super().__init__(message)
        self.limit: CallLimitName = limit


class RedirectRefusedError(Exception):
    """The answer is a redirect that is not followed."""

    code: Final = "OUTBOUND_REDIRECT_REFUSED"


class OutboundFailedError(Exception):
    """The request failed on the way: no connection, or an answer that broke
    off."""

    code: Final = "OUTBOUND_FAILED"


__all__ = [
    "BodyTooLargeError",
    "DenyHostError",
    "OutboundFailedError",
    "OutboundTimeoutError",
    "RedirectRefusedError",
    "RunLimitError",
    "UnsupportedTargetError",
]
