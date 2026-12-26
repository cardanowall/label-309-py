"""The limits of one run: how long it waits and how much it reads."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal, cast

#: The byte ceiling of one fetch when the caller names none.
DEFAULT_OUTBOUND_MAX_BYTES: Final = 64 * 1024 * 1024

#: The ceiling of one explorer answer. The answers are a transaction and a few
#: numbers; anything larger is not an answer this verifier would use.
EXPLORER_ANSWER_MAX_BYTES: Final = 4 * 1024 * 1024

# Stands for "eight fetches" until the ceiling of one fetch is known.
_EIGHT_FETCHES: Final = cast("int | None", object())

#: The limits that bound a whole run. ``None`` switches such a limit off.
RunLimitName = Literal["run_timeout_ms", "max_total_fetch_bytes", "max_fetch_attempts"]

#: The limits that bound one call.
CallLimitName = Literal["connect_timeout_ms", "idle_timeout_ms", "explorer_timeout_ms"]


@dataclass(frozen=True, kw_only=True)
class VerifyLimits:
    """Every limit has a default; name only the ones to change.

    Times are whole milliseconds, sizes whole bytes, all positive.
    """

    #: Establishing a connection. A transport does not say when one stands, so
    #: this and ``idle_timeout_ms`` bound the wait for the headers together.
    connect_timeout_ms: int = 10_000
    #: The longest silence inside one call: no header, then no body byte.
    idle_timeout_ms: int = 30_000
    #: One whole call to a chain explorer, whose answers are small.
    explorer_timeout_ms: int = 30_000
    #: The whole run, every call included. ``None`` for no limit.
    run_timeout_ms: int | None = 600_000
    #: The bytes of one fetch. The content of an item without ``enc`` is hashed
    #: while it arrives and never held, so for such content this can be raised
    #: to any size without a cost in memory. A Merkle leaves list and the
    #: ciphertext of a sealed item are held in memory whole, up to this many
    #: bytes each.
    max_fetch_bytes: int = DEFAULT_OUTBOUND_MAX_BYTES
    #: The content bytes of the whole run. Eight times ``max_fetch_bytes``
    #: unless named; ``None`` for no limit.
    max_total_fetch_bytes: int | None = _EIGHT_FETCHES
    #: The content requests of the whole run, redirect hops included. ``None``
    #: for no limit.
    max_fetch_attempts: int | None = 256

    def __post_init__(self) -> None:
        if self.max_total_fetch_bytes is _EIGHT_FETCHES:
            # A ceiling that is not a whole number is refused when the run
            # checks its input, before this value is looked at.
            fetch = self.max_fetch_bytes
            total = 8 * fetch if isinstance(fetch, int) else None
            object.__setattr__(self, "max_total_fetch_bytes", total)


#: Every limit, in the order a run checks them.
LIMIT_NAMES: Final[tuple[str, ...]] = (
    "connect_timeout_ms",
    "idle_timeout_ms",
    "explorer_timeout_ms",
    "run_timeout_ms",
    "max_fetch_bytes",
    "max_total_fetch_bytes",
    "max_fetch_attempts",
)

#: The limits that may be ``None``.
NULLABLE_LIMITS: Final[frozenset[str]] = frozenset(
    {"run_timeout_ms", "max_total_fetch_bytes", "max_fetch_attempts"}
)

__all__ = [
    "DEFAULT_OUTBOUND_MAX_BYTES",
    "EXPLORER_ANSWER_MAX_BYTES",
    "LIMIT_NAMES",
    "NULLABLE_LIMITS",
    "CallLimitName",
    "RunLimitName",
    "VerifyLimits",
]
