"""The network layer of the verifier: one transport contract, one recording
egress, the deny list and the limits of a run."""

from __future__ import annotations

from .body import body_of_bytes, collect_body
from .content_range import ContentRange, parse_content_range, parse_unsatisfied_range
from .deny_hosts import DENY_HOSTS_DEFAULT, denied_host_of, matches_deny_list
from .egress import (
    BodyProgress,
    Egress,
    EgressAnswer,
    EgressRequest,
    HttpCallRecord,
    wrap_fetch_outbound,
)
from .errors import (
    BodyTooLargeError,
    DenyHostError,
    OutboundFailedError,
    OutboundTimeoutError,
    RedirectRefusedError,
    RunLimitError,
    UnsupportedTargetError,
)
from .host import canonical_host
from .limits import DEFAULT_OUTBOUND_MAX_BYTES, VerifyLimits
from .redirect import MAX_REDIRECT_HOPS, redirect_target
from .transport import (
    FetchOutbound,
    FetchOutboundOptions,
    FetchOutboundResult,
    HttpMethod,
    HttpPurpose,
    default_fetch_outbound,
)

__all__ = [
    "DEFAULT_OUTBOUND_MAX_BYTES",
    "DENY_HOSTS_DEFAULT",
    "MAX_REDIRECT_HOPS",
    "BodyProgress",
    "BodyTooLargeError",
    "ContentRange",
    "DenyHostError",
    "Egress",
    "EgressAnswer",
    "EgressRequest",
    "FetchOutbound",
    "FetchOutboundOptions",
    "FetchOutboundResult",
    "HttpCallRecord",
    "HttpMethod",
    "HttpPurpose",
    "OutboundFailedError",
    "OutboundTimeoutError",
    "RedirectRefusedError",
    "RunLimitError",
    "UnsupportedTargetError",
    "VerifyLimits",
    "body_of_bytes",
    "canonical_host",
    "collect_body",
    "default_fetch_outbound",
    "denied_host_of",
    "matches_deny_list",
    "parse_content_range",
    "parse_unsatisfied_range",
    "redirect_target",
    "wrap_fetch_outbound",
]
