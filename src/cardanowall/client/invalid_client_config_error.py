"""Raised from the Label309Client constructor when the config cannot be
resolved into a usable client. Three things trigger it:

- no ``base_url`` was supplied (or it was empty). The client is
  gateway-agnostic and has no default host, so a base URL is required to know
  which HTTP origin to target;
- a time limit that is not a positive number of at least one millisecond;
- an ``api_key`` with a character that cannot travel in a request header (a
  space, a line break, anything outside visible ASCII). The key is otherwise
  opaque, and the message never contains it.

``code`` matches the TypeScript SDK's ``InvalidClientConfigError.code``.
"""

from __future__ import annotations


class InvalidClientConfigError(Exception):
    code = "INVALID_CLIENT_CONFIG"


__all__ = ["InvalidClientConfigError"]
