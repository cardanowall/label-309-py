"""Where a redirect answer may lead.

Arweave gateways answer ``{gateway}/{txid}`` with a redirect to a sandbox
subdomain of themselves, so a content fetch has to follow redirects to succeed
at all. Every other call treats a redirect as an ordinary answer that is not
the one it asked for.

A redirect is followed only over https and only to the host the fetch STARTED
from, or a subdomain of it. Anchoring on the first host, not on the previous
hop, keeps the allowed set from drifting along a chain.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from .deny_hosts import matches_deny_list
from .transport import HttpPurpose
from .url import is_unsafe_in_url, read_http_url

#: A redirect chain longer than this is refused.
MAX_REDIRECT_HOPS: Final = 5


def follows_redirects(purpose: HttpPurpose) -> bool:
    """Whether a redirect answer to a call of this purpose is followed at all."""
    return purpose == "arweave"


def max_requests_of_one_fetch(purpose: HttpPurpose) -> int:
    """The most requests one fetch of this purpose can come to: the first, and
    every redirect that is followed."""
    return 1 + MAX_REDIRECT_HOPS if follows_redirects(purpose) else 1


def redirect_target(
    *,
    purpose: HttpPurpose,
    deny_hosts: Sequence[str],
    start_url: str,
    from_url: str,
    location: str | None,
) -> str | None:
    """The address of the next request after a redirect answer, or ``None``
    when the answer is not followed.

    ``start_url`` is the address the fetch started from, ``from_url`` the one
    that answered with the redirect, ``location`` its Location header.
    """
    if not follows_redirects(purpose):
        return None
    if location is None or location == "" or is_unsafe_in_url(location):
        return None
    start = read_http_url(start_url)
    target = read_http_url(location, relative_to=from_url)
    if start is None or target is None:
        return None
    if start.scheme != "https" or target.scheme != "https" or target.has_credentials:
        return None
    if target.host != start.host and not target.host.endswith(f".{start.host}"):
        return None
    if matches_deny_list(target.host, deny_hosts):
        return None
    return str(target)


__all__ = ["MAX_REDIRECT_HOPS", "follows_redirects", "max_requests_of_one_fetch", "redirect_target"]
