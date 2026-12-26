"""Raised by the sealed submit when the caller claims stored content for an item
of the prepared seal and the claim does not hold.

A receipt or an upload session passed in for a retry is checked before any
network call: an unknown ``item_id``, a digest or byte count that differs from
the prepared ciphertext, an empty URI, or a duplicate receipt is rejected
outright rather than skipped. A receipt is a paid-storage claim, and honouring
a wrong one would publish a record whose URI points at bytes the prepared seal
never produced.

An answer of the gateway that is no receipt for the bytes it was sent is refused
by the upload itself: :class:`ResumableUploadError`, ``INVALID_RECEIPT``.
"""

from __future__ import annotations


class InvalidUploadReceiptError(Exception):
    """Stored content does not match the item of the prepared seal it is
    claimed for."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"INVALID_UPLOAD_RECEIPT: {detail}")
        self.detail: str = detail


__all__ = ["InvalidUploadReceiptError"]
