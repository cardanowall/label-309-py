"""Raised by the priced publish helpers (the sealed submits, their one-shot
wrappers and ``publish_merkle``) when a publish would cost more than the
caller's cap: ``max_usd_micros``, or, for a sealed submit given a price
preview and no explicit cap, the amount of that preview.

Nothing has been spent when the initial quote breaches the cap. A breach
found once the files are stored surfaces, for a sealed submit, inside a
``SubmitSealedError`` that carries the completed upload receipts.
"""

from __future__ import annotations


class MaxUsdExceededError(Exception):
    """A publish would cost more than the caller's price cap.

    ``quoted_usd_micros`` is the price that was held against the cap, as a
    decimal micro-USD string. Before anything is stored it is the total of the
    gateway's quote. Once the files are stored it is what their storage was
    charged plus what the publish would charge (the network and service parts
    of the quote it would consume). ``max_usd_micros`` is the caller's cap in
    USD micro-cents (1 USD = 1,000,000).
    """

    def __init__(self, quoted_usd_micros: str, max_usd_micros: int) -> None:
        super().__init__(
            f"MAX_USD_EXCEEDED: the price of {quoted_usd_micros} micro-USD exceeds "
            f"the {max_usd_micros} micro-USD cap"
        )
        self.quoted_usd_micros: str = quoted_usd_micros
        self.max_usd_micros: int = max_usd_micros


__all__ = ["MaxUsdExceededError"]
