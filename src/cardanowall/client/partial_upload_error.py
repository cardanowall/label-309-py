"""Raised by the helpers that need a storage URI (``upload_resumable``, the
sealed flow, ``publish_merkle``) when a file sent to ``/poe/uploads`` comes
back refused (``ok: false``).

The error carries the full ``UploadsResponse`` so callers can:

- retry just the refused indices (use :attr:`failed_indices` to subset their input)
- inspect per-file ``error.code`` / ``error.detail`` for diagnostics
- see which files DID land (a stored file is charged and its URI stays
  valid, so there is no reason to send it again)

A file refused with ``service-unavailable`` is a storage backend that is
momentarily unavailable; the helpers repeat such an upload themselves and
raise this error only once their retries are used up.
"""

from __future__ import annotations

from typing import cast

from .types import UploadFailureEntry, UploadsResponse


class PartialUploadError(Exception):
    response: UploadsResponse
    failed: tuple[UploadFailureEntry, ...]

    def __init__(self, response: UploadsResponse) -> None:
        # Only a refused entry carries ``ok: false``; a stored one carries
        # ``ok: true`` and an accepted one has no ``ok`` member at all.
        failed = [
            cast("UploadFailureEntry", entry)
            for entry in response["uploads"]
            if entry.get("ok") is False
        ]
        detail = "; ".join(
            f"[{f['idx']}] {f['error']['code']}: {f['error']['detail']}" for f in failed
        )
        super().__init__(
            f"{len(failed)} of {len(response['uploads'])} upload(s) failed: {detail}",
        )
        self.response = response
        self.failed = tuple(failed)

    @property
    def failed_indices(self) -> tuple[int, ...]:
        """The ``idx`` of every failed entry, in input order."""
        return tuple(f["idx"] for f in self.failed)


__all__ = ["PartialUploadError"]
