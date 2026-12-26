"""One reading of an http(s) address.

URL parsers disagree about a backslash, about white space, about control
characters and about escapes in a host: one reads
``https://a.example\\@b.example/`` as the host ``a.example``, another as
``b.example``. Whatever decides where a request may go has to read the address
the way the client that sends it does. So an address with such a character is
not read at all, every other one is split the one way RFC 3986 names, and
every part of this package that looks at a host takes it from here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urljoin

from .host import canonical_host

_UNSAFE = re.compile(r"[\\\s\x00-\x1f\x7f-\x9f]")
_ADDRESS = re.compile(r"(https?)://([^/?#]*)(.*)", re.IGNORECASE | re.DOTALL)
_PORT = re.compile(r"[0-9]{1,5}", re.ASCII)

_DEFAULT_PORT = {"http": 80, "https": 443}


def is_unsafe_in_url(text: str) -> bool:
    """Whether ``text`` carries a character URL parsers read differently."""
    return _UNSAFE.search(text) is not None


@dataclass(frozen=True)
class HttpUrl:
    scheme: Literal["http", "https"]
    #: The host in its canonical form.
    host: str
    #: The port the address names, or the one of its scheme.
    port: int
    has_credentials: bool
    #: Path, query and fragment as they were written, beginning with ``/``.
    rest: str

    def __str__(self) -> str:
        """The address with its host in canonical form and without a port
        that is the default of its scheme."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == _DEFAULT_PORT[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{port}{self.rest}"


def _host_and_port(text: str) -> tuple[str, str] | None:
    if text.startswith("["):
        host, bracket, after = text.partition("]")
        if bracket == "" or (after != "" and not after.startswith(":")):
            return None
        return host[1:], after[1:]
    host, _, port = text.partition(":")
    return host, port


def read_http_url(url: str, *, relative_to: str | None = None) -> HttpUrl | None:
    """``url`` as an absolute http or https address, or ``None`` when it is
    not one or cannot be read in one way only. With ``relative_to``, ``url``
    may be a reference relative to that address."""
    if is_unsafe_in_url(url):
        return None
    if relative_to is not None:
        try:
            url = urljoin(relative_to, url)
        except ValueError:
            return None
    match = _ADDRESS.fullmatch(url)
    if match is None:
        return None
    scheme: Literal["http", "https"] = "https" if match[1].lower() == "https" else "http"
    _, at, host_port = match[2].rpartition("@")
    split = _host_and_port(host_port)
    if split is None:
        return None
    host, port = split
    if host == "" or "%" in host or (port != "" and _PORT.fullmatch(port) is None):
        return None
    number = int(port) if port != "" else _DEFAULT_PORT[scheme]
    if number > 65535:
        return None
    rest = match[3]
    return HttpUrl(
        scheme=scheme,
        host=canonical_host(host),
        port=number,
        has_credentials=at != "",
        rest=rest if rest.startswith("/") else f"/{rest}",
    )


__all__ = ["HttpUrl", "is_unsafe_in_url", "read_http_url"]
