"""The deny list: hosts a run must never contact.

It is a filter on names and IP literals as they are written in a URL. It does
not resolve names, so it cannot see where a name points: keeping a verifier
away from an internal network takes a resolver-level control outside this
package.

Hosts are compared in their canonical form, so an entry covers every spelling
of the host it names.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from .host import canonical_host, is_loopback_ipv4
from .url import read_http_url

#: The loopback entries every run should deny. A deployment adds the hosts it
#: must stay independent of (its own gateway, its own viewer).
DENY_HOSTS_DEFAULT: Final[tuple[str, ...]] = ("localhost", "127.0.0.1")


def _is_local_target(host: str) -> bool:
    """What an entry of ``localhost`` stands for besides the name itself: its
    subdomains, the loopback and unspecified addresses of both families, and
    the link-local address cloud platforms serve instance metadata on."""
    return (
        host.endswith(".localhost")
        or is_loopback_ipv4(host)
        or host in ("0.0.0.0", "::1", "::", "169.254.169.254")  # noqa: S104
    )


def matches_deny_list(host: str, deny_hosts: Sequence[str]) -> bool:
    """Whether ``host`` is on the deny list.

    An entry is a host name or an IP literal in any spelling, or ``*.name``
    for every subdomain of ``name`` (the name itself is a separate entry). The
    entry ``localhost`` also covers ``*.localhost``, 127.0.0.0/8, ``0.0.0.0``,
    ``::1``, ``::`` and ``169.254.169.254``; the entry ``127.0.0.1`` covers
    127.0.0.0/8.
    """
    target = canonical_host(host)
    for entry in deny_hosts:
        if entry.startswith("*."):
            if target.endswith(f".{canonical_host(entry[2:])}"):
                return True
            continue
        denied = canonical_host(entry)
        if target == denied:
            return True
        if denied == "localhost" and _is_local_target(target):
            return True
        if denied == "127.0.0.1" and is_loopback_ipv4(target):
            return True
    return False


def denied_host_of(url: str, deny_hosts: Sequence[str]) -> str | None:
    """The host of ``url`` in its canonical form when it is on the deny list,
    otherwise ``None``. An address that cannot be read has no host."""
    if len(deny_hosts) == 0:
        return None
    address = read_http_url(url)
    if address is None or not matches_deny_list(address.host, deny_hosts):
        return None
    return address.host


__all__ = ["DENY_HOSTS_DEFAULT", "denied_host_of", "matches_deny_list"]
