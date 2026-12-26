"""``client.account.*`` — account read surface.

Wraps the account read route (suffix appended to the configured versioned
``base_url``):

* ``GET /account/balance`` → :meth:`AccountNamespace.balance`

Auth is required (Bearer with ``account:read`` scope, or a session cookie when
the gateway is browser-fronted). The configured API key is forwarded as
``Authorization: Bearer …``.

The balance is USD micro-cents carried as a decimal string on the wire
(``balance_usd_micros``). The SDK returns it verbatim as a string and never
coerces it to an ``int``, so the bigint value survives without precision loss.
"""

from __future__ import annotations

import re
from typing import cast

from .transport import ResolvedConfig, request
from .types import AccountBalance

# The balance on the wire: decimal digits, with a leading minus when the
# account is overdrawn.
_BALANCE_RE = re.compile(r"-?[0-9]+")


class AccountNamespace:
    """``GET /account/balance``."""

    def __init__(self, config: ResolvedConfig) -> None:
        self._config = config

    async def balance(self) -> AccountBalance:
        """Fetch the caller's current prepaid USD balance.

        Returns the typed :class:`AccountBalance` ``{ "balance_usd_micros":
        "<decimal string>" }`` verbatim from the gateway — the USD micro-cents
        value stays a string, never parsed into an ``int``, so no precision is
        lost. An account with no ledger activity yet reads ``"0"``.

        Requires authentication: 401 (:class:`UnauthorizedError`) when
        anonymous, 403 (:class:`InsufficientScopeError`) when the Bearer key
        lacks the ``account:read`` scope. An answer whose balance is not a
        decimal string raises :class:`MalformedResponseError`.
        """
        reply = await request(self._config, "GET", "/account/balance")
        root = reply.root()
        if _BALANCE_RE.fullmatch(reply.string(root, "balance_usd_micros")) is None:
            raise reply.malformed()
        return cast("AccountBalance", root)


__all__ = ["AccountNamespace"]
