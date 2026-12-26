"""The canonical form of a host.

Every spelling of a host is reduced to one form before it is compared, so
``2130706433``, ``0x7f.1`` and ``[::ffff:7f00:1]`` are all the host
``127.0.0.1``, and a name is compared in its ASCII (punycode) form.
"""

from __future__ import annotations

import ipaddress
import re

import httpx

_DECIMAL = re.compile(r"[0-9]+", re.ASCII)
_OCTAL = re.compile(r"[0-7]+", re.ASCII)
_HEXADECIMAL = re.compile(r"[0-9a-f]+", re.ASCII)


# The most digits a 32-bit value takes in each notation, leading zeros apart.
_MOST_DIGITS = {10: 10, 8: 11, 16: 8}


def _ipv4_number(part: str) -> int | None:
    """One part of an IPv4 address in the notations a resolver reads: decimal,
    octal behind a leading ``0``, hexadecimal behind ``0x``. ``None`` for a
    text that is no such part, and for a number no address can hold."""
    if part == "":
        return None
    digits, radix, allowed = part, 10, _DECIMAL
    if part.startswith("0x"):
        digits, radix, allowed = part[2:], 16, _HEXADECIMAL
    elif len(part) > 1 and part.startswith("0"):
        digits, radix, allowed = part[1:], 8, _OCTAL
    if digits == "":
        return 0
    if allowed.fullmatch(digits) is None:
        return None
    # The text comes from a server (a redirect target), and converting a
    # number takes time that grows with its length: one too long to be part
    # of an address is not converted at all.
    significant = digits.lstrip("0")
    if len(significant) > _MOST_DIGITS[radix]:
        return None
    return int(significant, radix) if significant != "" else 0


def _ipv4_of(name: str) -> str | None:
    """``name`` in dotted decimal when it is an IPv4 address in any notation:
    one to four parts, the last of which fills the bytes the others leave."""
    parts = name.split(".")
    if len(parts) > 4:
        return None
    numbers = [_ipv4_number(part) for part in parts]
    if any(number is None for number in numbers):
        return None
    *leading, last = (number for number in numbers if number is not None)
    if any(number > 255 for number in leading) or last >= 256 ** (4 - len(leading)):
        return None
    value = last
    for position, number in enumerate(leading):
        value += number << (8 * (3 - position))
    return str(ipaddress.IPv4Address(value))


def _ascii_name(name: str) -> str:
    """A host name in lower case and, when it is an international name, in its
    ASCII form. A text that is no host name comes back lower-cased."""
    lowered = name.lower()
    if lowered.isascii():
        return lowered
    try:
        # The conversion of the HTTP client that sends the requests, so that
        # a name is compared in the form it is contacted in.
        return httpx.URL(scheme="http", host=lowered).raw_host.decode("ascii")
    except httpx.InvalidURL:
        return lowered


def canonical_host(host: str) -> str:
    """The canonical form of a host: lower case, without brackets and without
    one trailing dot, an IPv4 address in dotted decimal whatever notation it
    was written in, an IPv6 address compressed, an IPv4-mapped IPv6 address as
    the IPv4 address it stands for. A text that is no host comes back
    lower-cased."""
    bare = host.strip()
    if bare.startswith("[") and bare.endswith("]"):
        bare = bare[1:-1]
    if ":" in bare:
        try:
            address = ipaddress.IPv6Address(bare)
        except ValueError:
            return bare.removesuffix(".").lower()
        mapped = address.ipv4_mapped
        return str(mapped) if mapped is not None else address.compressed
    name = _ascii_name(bare).removesuffix(".")
    return _ipv4_of(name) or name


def is_loopback_ipv4(host: str) -> bool:
    """Whether a host in canonical form is an address in 127.0.0.0/8."""
    return host.startswith("127.") and _ipv4_of(host) == host


__all__ = ["canonical_host", "is_loopback_ipv4"]
