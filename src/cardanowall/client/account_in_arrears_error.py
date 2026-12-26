"""402 ``account-in-arrears`` — the account owes the gateway money (a
reversed payment, such as a chargeback or a refund clawback, drove its
balance below zero), so it may not publish anything until the debt is
cleared.

Distinct from ``insufficient-funds``: that is a non-negative balance merely
too small for one operation, where topping up the difference lets the same
request through. Here every publish is refused, whatever it costs, until a
top-up brings the balance back to zero or above. Reads are unaffected.

Wire-format extension members (RFC 7807 §3.2). Money fields land as decimal
strings so JSON parsing preserves precision::

    {
      "balance_usd_micros": "<negative decimal string: minus the amount owed>",
      "top_up_url":         "<gateway-provided URL, optional>"
    }

There is no ``required_usd_micros``: the refusal is account-wide, not priced
against the request.

Field-name mapping (wire → SDK):
    balance_usd_micros → balance_usd_micros (string → int, negative)
    top_up_url         → top_up_url         (snake_case kept)

Idempotency contract: like every 402 this is non-committing — the server
does NOT cache the response under the request's ``Idempotency-Key``, so
after the debt is cleared the consumer MAY retry with the SAME
``Idempotency-Key``.
"""

from __future__ import annotations

from typing import Any

from .http_error import Label309HttpError, ProblemDetails


def _read_int_string(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    if (
        not value
        or (value[0] == "-" and not value[1:].isdigit())
        or (value[0] != "-" and not value.isdigit())
    ):
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _read_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


class AccountInArrearsError(Label309HttpError):
    balance_usd_micros: int | None
    """The effective balance in USD micros: negative by the amount owed."""
    top_up_url: str | None

    def __init__(
        self,
        *,
        problem: ProblemDetails,
        extensions: dict[str, Any] | None = None,
        request_id: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(
            problem=problem,
            extensions=extensions,
            request_id=request_id,
            retry_after_seconds=retry_after_seconds,
        )
        self.balance_usd_micros = _read_int_string(self.extensions.get("balance_usd_micros"))
        self.top_up_url = _read_str(self.extensions.get("top_up_url"))


__all__ = ["AccountInArrearsError"]
