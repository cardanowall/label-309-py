"""Two-phase sealed-PoE publishing.

Sealing is randomized by design (a fresh content key, nonce, and per-slot KEM
material on every wrap) and storage is paid, so any helper that couples
encryption to the network round-trips makes a failed publish expensive to
retry: the retry re-encrypts, pays for a second ciphertext upload, and produces
different record bytes that can never deduplicate gateway-side. This module
splits the flow at that seam:

- :func:`seal_prepare` — phase 1, pure and offline: hash and encrypt every
  item to a shared recipient set under one KEM, returning a
  :class:`PreparedSeal`. The artifact serializes to a versioned portable
  format (:meth:`PreparedSeal.to_json` / :meth:`PreparedSeal.from_json`), so a
  caller can persist it and retry a publish without ever re-encrypting.
- :func:`quote_prepared_seal` — a price preview for a prepared seal. Nothing
  is uploaded; UIs surface the price before committing to storage.
- :func:`sealed_record` / :func:`encode_sealed_record` — pure assembly seams:
  prepared material + one uploaded URI per item → the Label 309 record
  (object form or canonical bytes). Air-gapped flows sign and archive these
  bytes without a network connection.
- :func:`submit_sealed` — phase 2, the online orchestrator: exact-size quote
  (Arweave transaction ids are fixed-width, so the record size is known
  before any upload) → price-cap check → per-item ciphertext upload → quote
  refresh when a slow upload outlived the price lock → price-cap check
  against what was charged → encode (optionally sign) → publish. Every
  failure is a :class:`SubmitSealedError` holding what already exists (the
  prepared seal, the receipts of finished uploads, an unfinished upload
  session, the record bytes), so a retry continues from it instead of sealing
  or paying for storage a second time.
- :func:`publish_sealed` — the one-shot convenience wrapper:
  :func:`seal_prepare` followed by :func:`submit_sealed` in a single call. Its
  error carries the same material, prepared seal included, and the retry is
  the same call with that error added (``retry``), so it never encrypts twice.

Retrying a failed submit
------------------------

A retry must not turn one publish into two. Two rules keep it from doing so,
and the arguments are shaped so that following them takes no thought:

- Once the record bytes exist (:attr:`SubmitSealedError.record_bytes`), the
  retry publishes exactly those bytes. A gateway recognises record bytes it
  has accepted before, so a publish that did get through the first time, with
  only its answer lost, is not made or paid for again. Assembling the record a
  second time is not the same thing: a signer may sign differently each time,
  and then the bytes differ.
- Until they exist, the retry runs with the same signer, ``supersedes`` and
  price cap as the first call, or it would publish another record.

:func:`submit_sealed` takes the three things the error holds as ``uploaded``,
``upload_session`` and ``record_bytes``, next to its unchanged other
arguments. The one-shot calls take the error itself, as ``retry``, next to
their unchanged arguments.

A cancelled task is not a failed submit: ``asyncio.CancelledError`` is raised
as it is and carries nothing. A caller that may cancel uses the two phases and
passes ``on_uploaded``, which is given each receipt before anything else is
awaited.

The passphrase key path has the same five steps
(:func:`passphrase_seal_prepare`, :func:`quote_prepared_passphrase_seal`,
:func:`passphrase_sealed_record` / :func:`encode_passphrase_sealed_record`,
:func:`submit_passphrase_sealed`, :func:`publish_passphrase_sealed`) and a
portable artifact of its own (:class:`PreparedPassphraseSeal`). Both paths are
submitted by the same code.

No request made here carries an ``Idempotency-Key``. Storage is addressed by
the content's hash, so the same ciphertext is stored and charged once however
often it is sent, and the gateway deduplicates a publish on the record bytes.

The portable artifacts
----------------------

A recipient seal serializes as ``prepared_seal_json_v1``, a passphrase seal as
``prepared_passphrase_seal_json_v1``. Both are deliberately rigid so every SDK
produces identical bytes for identical prepared material:

- snake_case keys; byte fields are base64url **without padding**; integers
  are JSON numbers; no floats, no timestamps.
- The canonical form is compact UTF-8 JSON (no insignificant whitespace)
  with object keys sorted lexicographically by byte order at every nesting
  level. It is the only form ``from_json`` accepts.
- ``prepared_sha256`` is the lowercase-hex SHA-256 of the canonical form
  with the ``prepared_sha256`` member itself omitted. ``from_json``
  recomputes and verifies it, rejecting a corrupted artifact.
- Each ``item_id`` is the lowercase-hex SHA-256 of that item's ciphertext.

Neither document holds a secret: no passphrase, no content key, no plaintext.

Parity twin: the ``client/sealed`` module of the Rust SDK (crate
``cardanowall``) and the sealed helpers of ``@cardanowall/sdk-ts``.
"""

from __future__ import annotations

import base64
import binascii
import builtins
import inspect
import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Protocol, TypedDict, TypeVar, cast

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.hash import sha256
from cardanowall._crypto.sealed_poe import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    KEM_MLKEM768X25519,
    KEM_X25519,
    MAX_DECODED_ENVELOPE_BYTES,
    MAX_SLOTS,
    MIN_PASSPHRASE_BLOB_LENGTH,
    PASSPHRASE_ARGON2_CEILING,
    PASSPHRASE_ARGON2_M_MIN,
    PASSPHRASE_ARGON2_P_MIN,
    PASSPHRASE_ARGON2_T_MIN,
    PASSPHRASE_KDF_ARGON2ID,
    Argon2idParams,
    EciesSealedPoeError,
    PassphraseSealedPoeOutput,
    SealedEnvelope,
    SealedPoeOutput,
    SealedSlot,
    ecies_sealed_poe_wrap,
    passphrase_sealed_poe_seal,
    sealed_envelope_encoded_length,
)
from cardanowall.estimate import ItemShape, KemEncShape, RecordShape, estimate_record_bytes
from cardanowall.poe_standard import (
    EncryptionEnvelope,
    Item,
    PoeRecord,
    is_arweave_tx_uri,
    is_fetch_set_uri,
)

from .invalid_upload_receipt_error import InvalidUploadReceiptError
from .poe_wire import QuoteInput, request_quote, submit_record
from .publish import (
    FileToStore,
    Signer,
    SupportedHashAlg,
    SupportedKem,
    _arweave_uri_placeholder,
    _assert_signer,
    _encode_record,
    _enforce_max_usd_micros,
    _envelope_to_wire,
    _hash_content,
    _quote_is_fresh,
    _quote_to_publish_with,
    _quoted_usd_micros,
    _to_bytes,
    parse_supersedes_hex,
    resolve_hash_algs,
)
from .resumable_upload import (
    OnSessionCreated,
    ResumableUploadError,
    _is_charge,
    session_left_by,
    upload_resumable,
)
from .transport import ResolvedConfig
from .types import PublishResponse, QuoteResponse

# The exact byte length of a detached path-1 COSE_Sign1 (fully fixed-shape).
# The passphrase quote is exact build-and-measure, so it charges this fixed
# width for a signed record rather than the shape estimator. Mirrors
# ``cardanowall.estimate._COSE_SIGN1_PATH1_BYTES``.
_COSE_SIGN1_PATH1_BYTES = 109

# Default Argon2id work factors for a passphrase seal: the registry floors for
# memory (m = 65536 KiB) and iterations (t = 3) plus the RFC 9106 §4 recommended
# parallelism (p = 4). Every SDK uses the same default so a CLI-sealed passphrase
# record and a web-sealed one share work factors.
_PASSPHRASE_DEFAULT_M = 65536
_PASSPHRASE_DEFAULT_T = 3
_PASSPHRASE_DEFAULT_P = 4

# The 16-byte Argon2id salt drawn per passphrase envelope (the registry floor and
# product default) and the 24-byte content nonce.
_PASSPHRASE_SALT_BYTES = 16
_PASSPHRASE_NONCE_BYTES = 24

#: The version literal of the portable serialization of a recipient seal.
PREPARED_SEAL_JSON_VERSION = "prepared_seal_json_v1"
#: The version literal of the portable serialization of a passphrase seal.
PREPARED_PASSPHRASE_SEAL_JSON_VERSION = "prepared_passphrase_seal_json_v1"  # noqa: S105 — a format name, not a secret

_X25519_PUBLIC_KEY_LENGTH = 32
_MLKEM768X25519_PUBLIC_KEY_LENGTH = 1216
_ENVELOPE_NONCE_LENGTH = 24
_SLOTS_MAC_LENGTH = 32
_SLOT_WRAP_LENGTH = 48
_SLOT_EPK_LENGTH = 32
_SLOT_KEM_CT_LENGTH = 1120
_DIGEST_LENGTH = 32

# How one item is sealed: its content, the recipient keys, its hashes and the
# KEM in, the sealed item out. The public prepare seals with fresh secrets; the
# twin that reproduces vectors brings its own.
_SealItem = Callable[[bytes, Sequence[bytes], Mapping[str, bytes], SupportedKem], SealedPoeOutput]
_PassphraseSealItem = Callable[
    [bytes, str, Mapping[str, bytes], Argon2idParams], PassphraseSealedPoeOutput
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class SealPrepareError(Exception):
    """A failure of the pure sealed phases: :func:`seal_prepare` or the
    :func:`sealed_record` assembly seam.

    ``code`` discriminator values:

    - ``"NO_ITEMS"`` — the input carried no items.
    - ``"INVALID_ITEMS"`` — ``items`` was a single ``str`` or ``bytes`` value
      rather than a sequence of items. A lone ``str`` is a sequence of its
      characters and a lone ``bytes`` a sequence of its byte values, so
      iterating one would silently seal one item per element; the misuse is
      rejected instead. A ``str`` *element* of the sequence stays valid (it is
      sealed as its UTF-8 bytes).
    - ``"INVALID_RECIPIENT"`` — the recipient set was empty or a recipient
      public key was the wrong length for the chosen KEM (32 bytes for
      x25519, 1216 bytes for the X-Wing hybrid).
    - ``"URI_COUNT_MISMATCH"`` — the URI list does not carry exactly one
      storage URI per prepared item.
    - ``"INVALID_SUPERSEDES"`` — ``supersedes`` was not the 64-hex hash of
      the superseded transaction.
    - ``"INVALID_URI"`` — a storage URI is not a well-formed member of the
      record's ``{ar://, ipfs://}`` fetch set (the same grammar the canonical
      record validator enforces), so an assembled record would fail local
      validation on its content URIs.
    - ``"CRYPTO_FAILURE"`` — the sealed-PoE wrap or another cryptographic
      step failed.
    """

    NO_ITEMS = "NO_ITEMS"
    INVALID_ITEMS = "INVALID_ITEMS"
    INVALID_RECIPIENT = "INVALID_RECIPIENT"
    URI_COUNT_MISMATCH = "URI_COUNT_MISMATCH"
    INVALID_SUPERSEDES = "INVALID_SUPERSEDES"
    INVALID_URI = "INVALID_URI"
    CRYPTO_FAILURE = "CRYPTO_FAILURE"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


class PreparedSealJsonError(Exception):
    """A failure to parse or verify a portable prepared-seal document, of either
    kind (``prepared_seal_json_v1`` or ``prepared_passphrase_seal_json_v1``).

    ``code`` discriminator values:

    - ``"PARSE"`` — the document is not valid JSON for the schema
      (including unknown or duplicate members).
    - ``"UNSUPPORTED_VERSION"`` — the document declares a version this call
      does not read.
    - ``"INVALID"`` — a field violates the format's structural rules (bad
      base64url, a wrong-length component, an ``item_id`` that does not hash
      its ciphertext, an inconsistent KEM, cost parameters outside the sealing
      limits, a serialization that is not the canonical one, ...).
    - ``"FINGERPRINT_MISMATCH"`` — the stored ``prepared_sha256`` does not
      match the recomputed fingerprint of the canonical form; the artifact
      was corrupted in transit.
    """

    PARSE = "PARSE"
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    INVALID = "INVALID"
    FINGERPRINT_MISMATCH = "FINGERPRINT_MISMATCH"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


class SubmitSealedError(Exception):
    """The terminal error of the sealed submit and publish calls, for both the
    recipient and the passphrase path.

    Sealing is randomized and storage is paid, so the error carries everything
    that already exists and a retry can reuse. A two-phase caller repeats its
    call with :attr:`uploads`, :attr:`upload_session` and :attr:`record_bytes`
    added (as ``uploaded``, ``upload_session`` and ``record_bytes``); a
    one-shot caller repeats its call with the error added (as ``retry``).
    Nothing is encrypted again, finished uploads are skipped, an interrupted
    one continues, and a record that was already assembled is published as it
    is::

        submit = functools.partial(
            client.poe.submit_sealed, prepared=prepared, signer=signer, max_usd_micros=cap
        )
        try:
            submission = await submit()
        except SubmitSealedError as error:
            submission = await submit(
                uploaded=error.uploads,
                upload_session=error.upload_session,
                record_bytes=error.record_bytes,
            )

    :attr:`cause` is the underlying failure (also chained as ``__cause__``).
    """

    def __init__(
        self,
        cause: BaseException,
        *,
        prepared: PreparedSeal | PreparedPassphraseSeal | None = None,
        uploads: Sequence[UploadReceipt] = (),
        upload_session: SealedUploadSession | None = None,
        record_bytes: bytes | None = None,
    ) -> None:
        # The message lists only what this error actually holds, so a log line
        # never suggests a receipt or a session that is not there.
        held: list[str] = []
        if prepared is not None:
            held.append("the prepared seal")
        if uploads:
            held.append(f"{len(uploads)} upload receipt(s)")
        if upload_session is not None:
            held.append("one unfinished upload session")
        if record_bytes is not None:
            held.append("the record bytes")
        carried = f"carries {', '.join(held)}" if held else "nothing to resume from"
        super().__init__(f"sealed submit failed: {cause} ({carried})")
        #: The prepared seal the call worked on. ``None`` only when preparing
        #: itself failed (a one-shot call whose input could not be sealed), in
        #: which case nothing was sent anywhere.
        self.prepared: PreparedSeal | PreparedPassphraseSeal | None = prepared
        #: Receipts for every ciphertext stored before the failure: the
        #: caller-passed receipts that validated plus those completed during
        #: this call, in item order.
        self.uploads: tuple[UploadReceipt, ...] = tuple(uploads)
        #: The chunked upload that is still unfinished on the gateway, when
        #: there is one: the session this call left, or the one it was given
        #: and did not get to (a call that fails before its uploads hands the
        #: session back as it came).
        self.upload_session: SealedUploadSession | None = upload_session
        #: The exact record bytes the call was about to publish, once they
        #: existed (every item uploaded, the record assembled and, if asked,
        #: signed), or the bytes it was given to publish. A retry publishes
        #: these and assembles nothing.
        self.record_bytes: bytes | None = record_bytes
        self.cause: BaseException = cause


# ---------------------------------------------------------------------------
# Receipts and results
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UploadReceipt:
    """A validated resume token for one completed ciphertext upload — never a
    bare URI.

    Plainly constructible: a caller persists the fields (e.g. as JSON of its
    own shape) and rebuilds the receipt on retry. The submit validates every
    field against the prepared material before honouring it.
    """

    #: The prepared item this receipt covers (:attr:`PreparedSealItem.item_id`).
    item_id: str
    #: The storage URI the upload committed (e.g. ``ar://<tx>``).
    uri: str
    #: The SHA-256 of the uploaded ciphertext (32 bytes).
    ciphertext_sha256: builtins.bytes
    #: The uploaded byte count.
    bytes: int
    #: What the gateway charged for storing the ciphertext, in USD
    #: micro-cents, when it said. A retry counts it against the price cap;
    #: without it the storage part of the retry's quote stands in.
    charged_usd_micros: int | None = None


@dataclass(frozen=True)
class SealedUploadSession:
    """A chunked ciphertext upload that stopped before its end and is still on
    the gateway. Passed back through ``upload_session`` on the retry, the item
    it names is continued from the chunks already stored instead of sent again.

    Plainly constructible, like :class:`UploadReceipt`: a caller persists the
    two fields and rebuilds the value on retry.
    """

    #: The prepared item the session uploads (its ``item_id``).
    item_id: str
    #: The gateway's id of the upload session.
    session_id: str


@dataclass(frozen=True)
class SealedSubmission:
    """The result of a successful sealed submit or publish, on either path."""

    #: The gateway's publish response.
    response: PublishResponse
    #: The exact canonical-CBOR record bytes that were published — archive
    #: them (e.g. as ``record_hex`` in a receipt).
    record_bytes: bytes
    #: The storage URI of each item's ciphertext, in item order.
    uris: tuple[str, ...]
    #: The upload receipts, in item order. Persist them: a retry after a
    #: later failure resumes from them via the ``uploaded`` argument.
    uploads: tuple[UploadReceipt, ...]
    #: The price lock the publish consumed.
    quote: QuoteResponse


#: Told the receipt of a ciphertext the moment its upload is final. May return
#: an awaitable, which the submit awaits before it sends anything else.
OnUploaded = Callable[[UploadReceipt], Awaitable[None] | None]
#: Told the upload session of a ciphertext that travels in chunks, before the
#: first chunk is sent. May return an awaitable, which is awaited first.
OnUploadSession = Callable[[SealedUploadSession], Awaitable[None] | None]


# ---------------------------------------------------------------------------
# The prepared artifacts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PreparedSealItem:
    """One prepared item: the sealed form of one plaintext."""

    #: Lowercase-hex SHA-256 of the ciphertext — the item's stable identity
    #: across persistence and resume.
    item_id: str
    #: The segmented-STREAM ciphertext destined for off-chain storage.
    ciphertext: bytes
    #: The item's content-hash claims as ``(algorithm id, digest)`` pairs,
    #: sorted by algorithm id (byte order). Bound into the envelope's slots
    #: MAC.
    hashes: tuple[tuple[str, bytes], ...]
    #: The sealed envelope (the on-chain header material).
    envelope: SealedEnvelope


@dataclass(frozen=True)
class PreparedSeal:
    """The phase-1 artifact: every item sealed, nothing uploaded.

    Serializable via the versioned portable ``prepared_seal_json_v1`` format
    (:meth:`to_json` / :meth:`from_json`); see the module docs for the
    format's rules. The dataclass is frozen and every field is an immutable
    type, and construction re-verifies ``prepared_sha256`` against the
    content, so an in-memory artifact can never drift from its fingerprint.
    """

    #: The KEM every item is sealed under.
    kem: SupportedKem
    #: The prepared items, in input order.
    items: tuple[PreparedSealItem, ...]
    #: Lowercase-hex SHA-256 fingerprint of the canonical serialized form
    #: (with the fingerprint member itself omitted).
    prepared_sha256: str

    def __post_init__(self) -> None:
        computed = _fingerprint(_document_of(self.kem, self.items))
        if computed != self.prepared_sha256:
            raise ValueError(
                "prepared_sha256 does not match the artifact content; construct a "
                "PreparedSeal via seal_prepare() or PreparedSeal.from_json()"
            )

    def to_json(self) -> str:
        """Serialize to the portable ``prepared_seal_json_v1`` form (canonical:
        compact, byte-order-sorted keys, ``prepared_sha256`` included).
        """
        document = _document_of(self.kem, self.items)
        document["prepared_sha256"] = self.prepared_sha256
        return _canonical_json(document)

    @classmethod
    def from_json(cls, text: str) -> PreparedSeal:
        """Parse and verify a portable ``prepared_seal_json_v1`` document.

        The stored ``prepared_sha256`` is recomputed over the canonical form
        and must match; every structural rule of the format (component
        lengths, ``item_id`` = SHA-256 of the ciphertext, one consistent KEM)
        is re-validated. A final gate then requires the input to be the
        **exact** canonical serialization (``to_json`` of the reconstructed
        artifact): the canonical form is the only accepted form, so every
        lexical variant that re-serializes to the same content (an explicit
        ``null`` on an absent member, insignificant whitespace, unsorted keys,
        a non-minimal number) is rejected and every SDK reaches the same
        accept/reject verdict.

        Raises :class:`PreparedSealJsonError` on malformed JSON, an
        unsupported version, a structural violation, a fingerprint mismatch,
        or a non-canonical serialization.
        """
        return _load_document(
            text,
            version=PREPARED_SEAL_JSON_VERSION,
            shape=_parse_document_shape,
            build=_build_prepared_seal,
        )


# A passphrase seal delivers the content key through an Argon2id-stretched
# passphrase instead of per-recipient KEM slots, so its envelope carries a
# ``passphrase`` block (``{alg, salt, params}``) and no ``slots`` / ``slots_mac``
# / ``kem``.


@dataclass(frozen=True)
class PassphraseKdfParams:
    """The Argon2id cost parameters a passphrase seal is built under.

    The default is the product's producer default: the registry floors for
    memory (``m = 65536`` KiB) and iterations (``t = 3``) plus the RFC 9106 §4
    recommended parallelism (``p = 4``). Every SDK uses the same default so a
    CLI-sealed passphrase record and a web-sealed one share work factors.
    """

    #: Argon2id memory cost in KiB (``>= 65536``).
    m: int = _PASSPHRASE_DEFAULT_M
    #: Argon2id iteration count (``>= 3``).
    t: int = _PASSPHRASE_DEFAULT_T
    #: Argon2id parallelism (``>= 1``).
    p: int = _PASSPHRASE_DEFAULT_P


@dataclass(frozen=True)
class PreparedPassphraseItem:
    """One prepared passphrase item: the sealed form of one plaintext."""

    #: Lowercase-hex SHA-256 of the ciphertext — the item's stable identity.
    item_id: str
    #: The ``commitment(32) || STREAM`` ciphertext blob destined for storage.
    ciphertext: bytes
    #: The item's content-hash claims as ``(algorithm id, digest)`` pairs,
    #: sorted by algorithm id (byte order). Bound into the in-ciphertext key
    #: commitment.
    hashes: tuple[tuple[str, bytes], ...]
    #: The per-item Argon2id salt carried in the on-chain ``passphrase`` block.
    salt: bytes
    #: The per-item 24-byte content nonce.
    nonce: bytes
    #: The Argon2id cost parameters carried in the ``passphrase`` block.
    params: PassphraseKdfParams


@dataclass(frozen=True)
class PreparedPassphraseSeal:
    """The phase-1 artifact of a passphrase seal: every item sealed, nothing
    uploaded.

    Serializable via the versioned portable ``prepared_passphrase_seal_json_v1``
    format (:meth:`to_json` / :meth:`from_json`), so a caller can persist it and
    retry a publish without sealing again. It holds no secret: not the
    passphrase, not the content key, not the plaintext. Like
    :class:`PreparedSeal`, construction re-verifies ``prepared_sha256`` against
    the content.
    """

    #: The prepared items, in input order.
    items: tuple[PreparedPassphraseItem, ...]
    #: Lowercase-hex SHA-256 fingerprint of the canonical serialized form
    #: (with the fingerprint member itself omitted).
    prepared_sha256: str

    def __post_init__(self) -> None:
        computed = _fingerprint(_passphrase_document_of(self.items))
        if computed != self.prepared_sha256:
            raise ValueError(
                "prepared_sha256 does not match the artifact content; construct a "
                "PreparedPassphraseSeal via passphrase_seal_prepare() or "
                "PreparedPassphraseSeal.from_json()"
            )

    def to_json(self) -> str:
        """Serialize to the portable ``prepared_passphrase_seal_json_v1`` form
        (canonical: compact, byte-order-sorted keys, ``prepared_sha256``
        included).
        """
        document = _passphrase_document_of(self.items)
        document["prepared_sha256"] = self.prepared_sha256
        return _canonical_json(document)

    @classmethod
    def from_json(cls, text: str) -> PreparedPassphraseSeal:
        """Parse and verify a portable ``prepared_passphrase_seal_json_v1``
        document.

        As strict as :meth:`PreparedSeal.from_json`, with the same error codes:
        unknown members are refused, the stored ``prepared_sha256`` is
        recomputed and must match, every structural rule is re-validated
        (component lengths, ``item_id`` = SHA-256 of the ciphertext, the seal's
        AEAD and KDF, cost parameters within the sealing limits, a ciphertext
        long enough to hold a key commitment and one authentication tag), and
        only the canonical serialization is accepted.

        Raises :class:`PreparedSealJsonError`.
        """
        return _load_document(
            text,
            version=PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
            shape=_parse_passphrase_document_shape,
            build=_build_prepared_passphrase_seal,
        )


# A prepared item of either kind: both carry ``item_id``, ``ciphertext`` and
# ``hashes``, which is all that uploading and receipt checking look at.
_PreparedItem = PreparedSealItem | PreparedPassphraseItem
_AnyPreparedSeal = PreparedSeal | PreparedPassphraseSeal


# ---------------------------------------------------------------------------
# Portable serialization
# ---------------------------------------------------------------------------


class _DuplicateMemberError(ValueError):
    """A JSON object carried the same member twice; the fingerprint would be
    ambiguous, so the document is rejected at parse time."""

    def __init__(self, member: str) -> None:
        super().__init__(f"duplicate member {member!r}")
        self.member = member


def _reject_duplicate_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateMemberError(key)
        obj[key] = value
    return obj


def _document_of(kem: str, items: Sequence[PreparedSealItem]) -> dict[str, object]:
    """Lower the in-memory artifact to its serialization document, without
    the fingerprint member (the form the fingerprint is computed over)."""
    return {
        "version": PREPARED_SEAL_JSON_VERSION,
        "kem": kem,
        "items": [_encode_item_document(item) for item in items],
    }


def _encode_item_document(item: PreparedSealItem) -> dict[str, object]:
    envelope = item.envelope
    slots: list[dict[str, str]] = []
    for slot in envelope.slots:
        if envelope.kem == KEM_X25519:
            slots.append(
                {
                    "epk": _base64url_encode(slot.epk if slot.epk is not None else b""),
                    "wrap": _base64url_encode(slot.wrap),
                }
            )
        else:
            slots.append(
                {
                    "kem_ct": _base64url_encode(slot.kem_ct if slot.kem_ct is not None else b""),
                    "wrap": _base64url_encode(slot.wrap),
                }
            )
    return {
        "item_id": item.item_id,
        "ciphertext": _base64url_encode(item.ciphertext),
        "hashes": {alg: _base64url_encode(digest) for alg, digest in item.hashes},
        "envelope": {
            "scheme": envelope.scheme,
            "aead": envelope.aead,
            "kem": envelope.kem,
            "nonce": _base64url_encode(envelope.nonce),
            "slots": slots,
            "slots_mac": _base64url_encode(envelope.slots_mac),
        },
    }


def _canonical_json(document: dict[str, object]) -> str:
    """The canonical serialization: compact JSON with keys sorted by byte
    order at every nesting level.

    Every key of the format is ASCII, so Python's code-point sort equals the
    byte-order sort the format pins.
    """
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _fingerprint(document: dict[str, object]) -> str:
    """Lowercase-hex SHA-256 of the canonical form without the fingerprint
    member. The caller must pass a document with no ``prepared_sha256``."""
    return sha256(_canonical_json(document).encode("utf-8")).hex()


def _parse_error(detail: str) -> PreparedSealJsonError:
    return PreparedSealJsonError(PreparedSealJsonError.PARSE, detail)


def _require_object(
    value: object, context: str, allowed: frozenset[str], required: frozenset[str]
) -> dict[str, object]:
    """Strict-schema gate for one JSON object level: the member set must sit
    between ``required`` and ``allowed`` — unknown members are rejected so an
    unauthenticated field can never ride under a valid fingerprint."""
    if not isinstance(value, dict):
        raise _parse_error(f"{context} must be a JSON object")
    for key in value:
        if key not in allowed:
            raise _parse_error(f"{context} carries an unknown member {key!r}")
    for key in required:
        if key not in value:
            raise _parse_error(f"{context} is missing the member {key!r}")
    return cast("dict[str, object]", value)


def _require_str(value: object, context: str) -> str:
    if not isinstance(value, str):
        raise _parse_error(f"{context} must be a string")
    return value


def _require_unsigned(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _parse_error(f"{context} must be an unsigned integer")
    return value


def _parse_top_level(root: object, members: frozenset[str]) -> dict[str, object]:
    """Validate the top level of a document: ``version``, ``items``, the
    optional ``prepared_sha256`` and the ``members`` its kind adds. An explicit
    ``null`` on the optional member reads as absent."""
    required = frozenset({"version", "items"}) | members
    document = _require_object(
        root,
        "document",
        allowed=required | frozenset({"prepared_sha256"}),
        required=required,
    )
    _require_str(document["version"], "version")
    if "prepared_sha256" in document:
        if document["prepared_sha256"] is None:
            del document["prepared_sha256"]
        else:
            _require_str(document["prepared_sha256"], "prepared_sha256")
    if not isinstance(document["items"], list):
        raise _parse_error("items must be an array")
    return document


_ITEM_MEMBERS = frozenset({"item_id", "ciphertext", "hashes", "envelope"})


def _parse_item_members(value: object, context: str) -> dict[str, object]:
    """Validate the members every serialized item has, whatever seals it, and
    return the item so the caller can go on to its envelope."""
    item = _require_object(value, context, allowed=_ITEM_MEMBERS, required=_ITEM_MEMBERS)
    _require_str(item["item_id"], f"{context}.item_id")
    _require_str(item["ciphertext"], f"{context}.ciphertext")
    hashes = item["hashes"]
    if not isinstance(hashes, dict):
        raise _parse_error(f"{context}.hashes must be a JSON object")
    for alg, digest in hashes.items():
        _require_str(digest, f"{context}.hashes[{alg!r}]")
    return item


def _decode_item_common(
    item: dict[str, object], invalid: Callable[[str], PreparedSealJsonError]
) -> tuple[str, bytes, tuple[tuple[str, bytes], ...]]:
    """Decode what every prepared item has: the ciphertext, the ``item_id``
    that must be its SHA-256, and the hash map (sorted by algorithm id)."""
    ciphertext = _base64url_decode(cast("str", item["ciphertext"]))
    if ciphertext is None:
        raise invalid("ciphertext is not unpadded base64url")
    item_id = cast("str", item["item_id"])
    if not _is_lowercase_hex(item_id, 64):
        raise invalid("item_id must be 64 lowercase-hex characters")
    if item_id != sha256(ciphertext).hex():
        raise invalid("item_id is not the SHA-256 of the ciphertext")

    hash_documents = cast("dict[str, str]", item["hashes"])
    if not hash_documents:
        raise invalid("hashes must be non-empty")
    hashes: list[tuple[str, bytes]] = []
    for alg, digest_text in hash_documents.items():
        digest = _base64url_decode(digest_text)
        if digest is None:
            raise invalid(f"hashes[{alg!r}] is not unpadded base64url")
        if len(digest) != _DIGEST_LENGTH:
            raise invalid(f"hashes[{alg!r}] must be {_DIGEST_LENGTH} bytes")
        hashes.append((alg, digest))
    hashes.sort(key=lambda pair: pair[0].encode("utf-8"))
    return item_id, ciphertext, tuple(hashes)


class _Portable(Protocol):
    def to_json(self) -> str: ...


_Artifact = TypeVar("_Artifact", bound=_Portable)


def _load_document(
    text: str,
    *,
    version: str,
    shape: Callable[[object], dict[str, object]],
    build: Callable[[dict[str, object], str], _Artifact],
) -> _Artifact:
    """The parse both documents share: strict JSON, the kind's ``shape``, the
    version, the fingerprint, the kind's ``build``, and last the requirement
    that the input is the canonical serialization."""
    try:
        root = json.loads(text, object_pairs_hook=_reject_duplicate_members)
    except _DuplicateMemberError as e:
        raise PreparedSealJsonError(
            PreparedSealJsonError.PARSE, f"duplicate member {e.member!r}"
        ) from e
    except (json.JSONDecodeError, ValueError) as e:
        raise PreparedSealJsonError(PreparedSealJsonError.PARSE, str(e)) from e

    document = shape(root)
    declared = cast("str", document["version"])
    if declared != version:
        raise PreparedSealJsonError(
            PreparedSealJsonError.UNSUPPORTED_VERSION,
            f"{declared!r} (expected {version!r})",
        )
    stored = cast("str | None", document.pop("prepared_sha256", None))
    if stored is None:
        raise PreparedSealJsonError(PreparedSealJsonError.INVALID, "prepared_sha256 is required")
    if not _is_lowercase_hex(stored, 64):
        raise PreparedSealJsonError(
            PreparedSealJsonError.INVALID,
            "prepared_sha256 must be 64 lowercase-hex characters",
        )
    # A JSON string escape can decode to a lone surrogate, which has no
    # UTF-8 encoding; the canonical form (and the fingerprint over it) must
    # be valid UTF-8, so surface that as a structural rejection rather than
    # letting an undeclared UnicodeEncodeError escape.
    try:
        computed = _fingerprint(document)
        if computed != stored:
            raise PreparedSealJsonError(
                PreparedSealJsonError.FINGERPRINT_MISMATCH,
                f"stored {stored} != computed {computed}",
            )
        artifact = build(document, stored)
        # Canonical-form backstop: only the exact canonical serialization is
        # accepted. The structural checks and the fingerprint above pin the
        # semantic content; this gate additionally rejects every accepted-
        # but-non-canonical lexical variant, keeping the verdict identical
        # across SDKs by construction.
        if artifact.to_json() != text:
            raise PreparedSealJsonError(
                PreparedSealJsonError.INVALID,
                f"not the canonical {version} serialization",
            )
    except UnicodeEncodeError as e:
        raise PreparedSealJsonError(
            PreparedSealJsonError.INVALID,
            "a string is not valid UTF-8 (a lone surrogate escape)",
        ) from e
    return artifact


# --- prepared_seal_json_v1 (a recipient seal) -------------------------------


def _parse_document_shape(root: object) -> dict[str, object]:
    """Validate the raw parsed JSON against the strict document schema,
    returning the document the fingerprint is computed over."""
    document = _parse_top_level(root, frozenset({"kem"}))
    _require_str(document["kem"], "kem")
    for index, item in enumerate(cast("list[object]", document["items"])):
        _parse_item_shape(item, f"items[{index}]")
    return document


_ENVELOPE_MEMBERS = frozenset({"scheme", "aead", "kem", "nonce", "slots", "slots_mac"})


def _parse_item_shape(value: object, context: str) -> None:
    item = _parse_item_members(value, context)
    envelope = _require_object(
        item["envelope"],
        f"{context}.envelope",
        allowed=_ENVELOPE_MEMBERS,
        required=_ENVELOPE_MEMBERS,
    )
    _require_unsigned(envelope["scheme"], f"{context}.envelope.scheme")
    _require_str(envelope["aead"], f"{context}.envelope.aead")
    _require_str(envelope["kem"], f"{context}.envelope.kem")
    _require_str(envelope["nonce"], f"{context}.envelope.nonce")
    _require_str(envelope["slots_mac"], f"{context}.envelope.slots_mac")
    slots = envelope["slots"]
    if not isinstance(slots, list):
        raise _parse_error(f"{context}.envelope.slots must be an array")
    for slot_index, slot_value in enumerate(slots):
        slot_context = f"{context}.envelope.slots[{slot_index}]"
        slot = _require_object(
            slot_value,
            slot_context,
            allowed=frozenset({"epk", "kem_ct", "wrap"}),
            required=frozenset({"wrap"}),
        )
        _require_str(slot["wrap"], f"{slot_context}.wrap")
        for optional in ("epk", "kem_ct"):
            if optional in slot:
                if slot[optional] is None:
                    del slot[optional]
                else:
                    _require_str(slot[optional], f"{slot_context}.{optional}")


def _build_prepared_seal(document: dict[str, object], stored: str) -> PreparedSeal:
    kem_wire = cast("str", document["kem"])
    kem: SupportedKem
    if kem_wire == KEM_X25519:
        kem = "x25519"
    elif kem_wire == KEM_MLKEM768X25519:
        kem = "mlkem768x25519"
    else:
        raise PreparedSealJsonError(PreparedSealJsonError.INVALID, f"unknown kem {kem_wire!r}")
    item_documents = cast("list[dict[str, object]]", document["items"])
    if not item_documents:
        raise PreparedSealJsonError(PreparedSealJsonError.INVALID, "items must be non-empty")
    items = tuple(
        _decode_item_document(index, item, kem_wire) for index, item in enumerate(item_documents)
    )
    return PreparedSeal(kem=kem, items=items, prepared_sha256=stored)


def _decode_item_document(index: int, item: dict[str, object], kem_wire: str) -> PreparedSealItem:
    """Decode and structurally validate one serialized item."""

    def invalid(detail: str) -> PreparedSealJsonError:
        return PreparedSealJsonError(PreparedSealJsonError.INVALID, f"items[{index}]: {detail}")

    item_id, ciphertext, hashes = _decode_item_common(item, invalid)

    envelope = cast("dict[str, object]", item["envelope"])
    scheme = cast("int", envelope["scheme"])
    if scheme != 1:
        raise invalid(f"envelope.scheme must be 1, got {scheme}")
    aead = cast("str", envelope["aead"])
    if aead != AEAD_CHACHA20_POLY1305_STREAM64K:
        raise invalid(f"envelope.aead must be {AEAD_CHACHA20_POLY1305_STREAM64K!r}")
    envelope_kem = cast("str", envelope["kem"])
    if envelope_kem != kem_wire:
        raise invalid("envelope.kem must match the document's kem")
    nonce = _base64url_decode(cast("str", envelope["nonce"]))
    if nonce is None or len(nonce) != _ENVELOPE_NONCE_LENGTH:
        raise invalid(
            f"envelope.nonce must be {_ENVELOPE_NONCE_LENGTH} bytes of unpadded base64url"
        )
    slots_mac = _base64url_decode(cast("str", envelope["slots_mac"]))
    if slots_mac is None or len(slots_mac) != _SLOTS_MAC_LENGTH:
        raise invalid(f"envelope.slots_mac must be {_SLOTS_MAC_LENGTH} bytes of unpadded base64url")
    slot_documents = cast("list[dict[str, str]]", envelope["slots"])
    if not slot_documents:
        raise invalid("envelope.slots must be non-empty")
    # The bounds a fresh seal keeps: an envelope beyond them is one that no
    # reader opens and no record may carry, so its ciphertext is not uploaded.
    if len(slot_documents) > MAX_SLOTS:
        raise invalid(f"envelope.slots must hold at most {MAX_SLOTS} slots")
    sealed_envelope = SealedEnvelope(
        scheme=1,
        aead=aead,
        kem=envelope_kem,
        nonce=nonce,
        slots=_decode_slot_documents(slot_documents, kem_wire, invalid),
        slots_mac=slots_mac,
    )
    if sealed_envelope_encoded_length(sealed_envelope) > MAX_DECODED_ENVELOPE_BYTES:
        raise invalid(
            f"envelope must be at most {MAX_DECODED_ENVELOPE_BYTES} bytes of canonical CBOR"
        )

    return PreparedSealItem(
        item_id=item_id, ciphertext=ciphertext, hashes=hashes, envelope=sealed_envelope
    )


def _decode_slot_documents(
    slots: list[dict[str, str]],
    kem_wire: str,
    invalid: Callable[[str], PreparedSealJsonError],
) -> tuple[SealedSlot, ...]:
    """Decode the per-KEM slot array, enforcing the KEM-relevant field per
    slot: an x25519 slot carries ``epk``, a hybrid slot carries ``kem_ct``,
    and the other member must be absent."""
    out: list[SealedSlot] = []
    for slot_index, slot in enumerate(slots):
        wrap = _base64url_decode(slot["wrap"])
        if wrap is None or len(wrap) != _SLOT_WRAP_LENGTH:
            raise invalid(
                f"envelope.slots[{slot_index}].wrap must be {_SLOT_WRAP_LENGTH} bytes "
                "of unpadded base64url"
            )
        if kem_wire == KEM_X25519:
            if "kem_ct" in slot:
                raise invalid(f"envelope.slots[{slot_index}] carries kem_ct on an x25519 envelope")
            epk = _base64url_decode(slot["epk"]) if "epk" in slot else None
            if epk is None or len(epk) != _SLOT_EPK_LENGTH:
                raise invalid(
                    f"envelope.slots[{slot_index}].epk must be {_SLOT_EPK_LENGTH} bytes "
                    "of unpadded base64url"
                )
            out.append(SealedSlot(epk=epk, wrap=wrap))
        else:
            if "epk" in slot:
                raise invalid(
                    f"envelope.slots[{slot_index}] carries epk on an mlkem768x25519 envelope"
                )
            kem_ct = _base64url_decode(slot["kem_ct"]) if "kem_ct" in slot else None
            if kem_ct is None or len(kem_ct) != _SLOT_KEM_CT_LENGTH:
                raise invalid(
                    f"envelope.slots[{slot_index}].kem_ct must be {_SLOT_KEM_CT_LENGTH} "
                    "bytes of unpadded base64url"
                )
            out.append(SealedSlot(kem_ct=kem_ct, wrap=wrap))
    return tuple(out)


# --- prepared_passphrase_seal_json_v1 (a passphrase seal) ---------------------


def _passphrase_document_of(items: Sequence[PreparedPassphraseItem]) -> dict[str, object]:
    """Lower the in-memory artifact to its serialization document, without
    the fingerprint member (the form the fingerprint is computed over)."""
    return {
        "version": PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
        "items": [
            {
                "item_id": item.item_id,
                "ciphertext": _base64url_encode(item.ciphertext),
                "hashes": {alg: _base64url_encode(digest) for alg, digest in item.hashes},
                "envelope": {
                    "scheme": 1,
                    "aead": AEAD_CHACHA20_POLY1305_STREAM64K,
                    "nonce": _base64url_encode(item.nonce),
                    "passphrase": {
                        "alg": PASSPHRASE_KDF_ARGON2ID,
                        "params": {"m": item.params.m, "t": item.params.t, "p": item.params.p},
                        "salt": _base64url_encode(item.salt),
                    },
                },
            }
            for item in items
        ],
    }


_PASSPHRASE_ENVELOPE_MEMBERS = frozenset({"scheme", "aead", "nonce", "passphrase"})
_PASSPHRASE_BLOCK_MEMBERS = frozenset({"alg", "params", "salt"})
_PASSPHRASE_PARAM_MEMBERS = frozenset({"m", "t", "p"})


def _parse_passphrase_document_shape(root: object) -> dict[str, object]:
    """Validate the raw parsed JSON against the strict document schema,
    returning the document the fingerprint is computed over."""
    document = _parse_top_level(root, frozenset())
    for index, value in enumerate(cast("list[object]", document["items"])):
        context = f"items[{index}]"
        item = _parse_item_members(value, context)
        envelope = _require_object(
            item["envelope"],
            f"{context}.envelope",
            allowed=_PASSPHRASE_ENVELOPE_MEMBERS,
            required=_PASSPHRASE_ENVELOPE_MEMBERS,
        )
        _require_unsigned(envelope["scheme"], f"{context}.envelope.scheme")
        _require_str(envelope["aead"], f"{context}.envelope.aead")
        _require_str(envelope["nonce"], f"{context}.envelope.nonce")
        block_context = f"{context}.envelope.passphrase"
        block = _require_object(
            envelope["passphrase"],
            block_context,
            allowed=_PASSPHRASE_BLOCK_MEMBERS,
            required=_PASSPHRASE_BLOCK_MEMBERS,
        )
        _require_str(block["alg"], f"{block_context}.alg")
        _require_str(block["salt"], f"{block_context}.salt")
        params = _require_object(
            block["params"],
            f"{block_context}.params",
            allowed=_PASSPHRASE_PARAM_MEMBERS,
            required=_PASSPHRASE_PARAM_MEMBERS,
        )
        for name in ("m", "t", "p"):
            _require_unsigned(params[name], f"{block_context}.params.{name}")
    return document


def _build_prepared_passphrase_seal(
    document: dict[str, object], stored: str
) -> PreparedPassphraseSeal:
    item_documents = cast("list[dict[str, object]]", document["items"])
    if not item_documents:
        raise PreparedSealJsonError(PreparedSealJsonError.INVALID, "items must be non-empty")
    items = tuple(
        _decode_passphrase_item_document(index, item) for index, item in enumerate(item_documents)
    )
    return PreparedPassphraseSeal(items=items, prepared_sha256=stored)


def _decode_passphrase_item_document(index: int, item: dict[str, object]) -> PreparedPassphraseItem:
    """Decode and structurally validate one serialized passphrase item."""

    def invalid(detail: str) -> PreparedSealJsonError:
        return PreparedSealJsonError(PreparedSealJsonError.INVALID, f"items[{index}]: {detail}")

    item_id, ciphertext, hashes = _decode_item_common(item, invalid)
    if len(ciphertext) < MIN_PASSPHRASE_BLOB_LENGTH:
        raise invalid(
            f"ciphertext must be at least {MIN_PASSPHRASE_BLOB_LENGTH} bytes "
            "(a key commitment and one authentication tag)"
        )

    envelope = cast("dict[str, object]", item["envelope"])
    scheme = cast("int", envelope["scheme"])
    if scheme != 1:
        raise invalid(f"envelope.scheme must be 1, got {scheme}")
    if envelope["aead"] != AEAD_CHACHA20_POLY1305_STREAM64K:
        raise invalid(f"envelope.aead must be {AEAD_CHACHA20_POLY1305_STREAM64K!r}")
    nonce = _base64url_decode(cast("str", envelope["nonce"]))
    if nonce is None or len(nonce) != _PASSPHRASE_NONCE_BYTES:
        raise invalid(
            f"envelope.nonce must be {_PASSPHRASE_NONCE_BYTES} bytes of unpadded base64url"
        )
    block = cast("dict[str, object]", envelope["passphrase"])
    if block["alg"] != PASSPHRASE_KDF_ARGON2ID:
        raise invalid(f"envelope.passphrase.alg must be {PASSPHRASE_KDF_ARGON2ID!r}")
    salt = _base64url_decode(cast("str", block["salt"]))
    if salt is None or len(salt) != _PASSPHRASE_SALT_BYTES:
        raise invalid(
            f"envelope.passphrase.salt must be {_PASSPHRASE_SALT_BYTES} bytes of unpadded base64url"
        )
    # The same bounds the seal itself is built under, floors and ceiling, so a
    # document that parses describes an envelope the record encoder and a
    # recipient's open will not refuse: read back above the ceiling, its
    # ciphertexts would be uploaded and paid for before anything refused it.
    raw_params = cast("dict[str, int]", block["params"])
    params = PassphraseKdfParams(m=raw_params["m"], t=raw_params["t"], p=raw_params["p"])
    ceiling = PASSPHRASE_ARGON2_CEILING
    if not (
        PASSPHRASE_ARGON2_M_MIN <= params.m <= ceiling.m
        and PASSPHRASE_ARGON2_T_MIN <= params.t <= ceiling.t
        and PASSPHRASE_ARGON2_P_MIN <= params.p <= ceiling.p
    ):
        raise invalid(
            f"envelope.passphrase.params must satisfy "
            f"{PASSPHRASE_ARGON2_M_MIN} <= m <= {ceiling.m}, "
            f"{PASSPHRASE_ARGON2_T_MIN} <= t <= {ceiling.t}, "
            f"{PASSPHRASE_ARGON2_P_MIN} <= p <= {ceiling.p}"
        )

    return PreparedPassphraseItem(
        item_id=item_id,
        ciphertext=ciphertext,
        hashes=hashes,
        salt=salt,
        nonce=nonce,
        params=params,
    )


# ---------------------------------------------------------------------------
# Phase 1 — sealing to recipients
# ---------------------------------------------------------------------------


def seal_prepare(
    *,
    items: Sequence[bytes | str],
    recipients: Sequence[bytes],
    kem: SupportedKem = "mlkem768x25519",
    hash_algs: Sequence[SupportedHashAlg] = (),
) -> PreparedSeal:
    """Seal every item to the shared recipient set, drawing every secret from
    the operating-system CSPRNG. Pure and offline: no I/O, no network.

    One KEM covers the whole prepared set (mixing KEMs across slots is
    forbidden by the standard, and mixing them across the items of one record
    would silently weaken the strongest envelope to the weakest). ``items``
    must be a sequence of items; a ``str`` *element* is sealed as its UTF-8
    bytes, but a bare ``str`` or ``bytes`` passed as ``items`` is rejected
    (it would otherwise seal one item per character/byte) — wrap a lone value
    in a list, e.g. ``items=[value]``.

    ``hash_algs`` lists the content-hash algorithms each item is co-hashed
    under (empty defaults to a single ``sha2-256``); every digest is bound into
    the envelope's slots MAC. A single algorithm encodes byte-identically to a
    single-hash seal.

    Raises :class:`SealPrepareError` when ``items`` is a bare ``str``/``bytes``
    value, the input carries no items, the recipient set is empty or a key is
    the wrong length for the chosen KEM, or the cryptographic wrap fails.
    Raises :class:`cardanowall.MlKemUnavailableError`, as it is, under
    ``kem="mlkem768x25519"`` (the default) on an installation whose OpenSSL has
    no ML-KEM: nothing is wrong with the items or the keys, and
    ``kem="x25519"`` still seals there.
    """
    return _prepare(
        items=items, recipients=recipients, kem=kem, hash_algs=hash_algs, seal_item=_seal_fresh
    )


def _seal_fresh(
    content: bytes,
    recipient_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: SupportedKem,
) -> SealedPoeOutput:
    return ecies_sealed_poe_wrap(
        plaintext=content, recipient_public_keys=recipient_keys, hashes=hashes, kem=kem
    )


def _prepare(
    *,
    items: Sequence[bytes | str],
    recipients: Sequence[bytes],
    kem: SupportedKem,
    hash_algs: Sequence[SupportedHashAlg],
    seal_item: _SealItem,
) -> PreparedSeal:
    """The prepare path behind :func:`seal_prepare` and its vector twin in
    :mod:`cardanowall.testing`; they differ only in ``seal_item``, where the
    secrets of an item come from."""
    if isinstance(items, (str, bytes, bytearray)):
        # A lone str/bytes value IS a Sequence, so iterating it would seal one
        # item per character/byte instead of one item for the whole value.
        # Require an actual sequence of items; a str element inside it is fine.
        raise SealPrepareError(
            SealPrepareError.INVALID_ITEMS,
            "items must be a sequence of items (each bytes or str), not a single "
            "str or bytes value; wrap a lone value in a list, e.g. items=[value]",
        )
    if len(items) == 0:
        raise SealPrepareError(SealPrepareError.NO_ITEMS, "at least one item is required")
    if len(recipients) == 0:
        raise SealPrepareError(
            SealPrepareError.INVALID_RECIPIENT,
            "at least one recipient public key is required",
        )
    if kem not in (KEM_X25519, KEM_MLKEM768X25519):
        raise SealPrepareError(
            SealPrepareError.CRYPTO_FAILURE,
            f"kem={kem!r} unsupported (expected 'x25519' or 'mlkem768x25519')",
        )
    expected_length = (
        _X25519_PUBLIC_KEY_LENGTH if kem == KEM_X25519 else _MLKEM768X25519_PUBLIC_KEY_LENGTH
    )
    recipient_keys = [bytes(recipient) for recipient in recipients]
    if any(len(recipient) != expected_length for recipient in recipient_keys):
        raise SealPrepareError(
            SealPrepareError.INVALID_RECIPIENT,
            f"a recipient public key is not {expected_length} bytes for kem={kem!r}",
        )

    resolved_algs = resolve_hash_algs(None, hash_algs)
    prepared_items: list[PreparedSealItem] = []
    for item in items:
        content = bytes(_to_bytes(item))
        # Every digest is bound into the slot-set MAC, so the envelope commits
        # to exactly the `hashes` map this record will carry. A single algorithm
        # produces the same one-entry map (and identical bytes) as before
        # co-hashing.
        hashes: dict[str, bytes] = {alg: _hash_content(content, alg) for alg in resolved_algs}
        try:
            sealed = seal_item(content, recipient_keys, hashes, kem)
        except EciesSealedPoeError as e:
            raise SealPrepareError(SealPrepareError.CRYPTO_FAILURE, str(e)) from e
        prepared_items.append(
            PreparedSealItem(
                item_id=sha256(sealed.ciphertext).hex(),
                ciphertext=sealed.ciphertext,
                # The item's hash map is sorted by algorithm id (byte order) so
                # it matches the canonical order the record encoder and the
                # portable serialization both emit.
                hashes=tuple(sorted(hashes.items(), key=lambda pair: pair[0].encode("utf-8"))),
                envelope=sealed.envelope,
            )
        )

    fingerprint = _fingerprint(_document_of(kem, prepared_items))
    return PreparedSeal(kem=kem, items=tuple(prepared_items), prepared_sha256=fingerprint)


# ---------------------------------------------------------------------------
# Phase 1 — sealing under a passphrase
# ---------------------------------------------------------------------------


def passphrase_seal_prepare(
    *,
    items: Sequence[bytes | str],
    passphrase: str,
    hash_algs: Sequence[SupportedHashAlg] = (),
    params: PassphraseKdfParams | None = None,
) -> PreparedPassphraseSeal:
    """Seal every item under the shared passphrase, drawing every salt and
    nonce from the operating-system CSPRNG. Pure and offline: no I/O, no
    network.

    ``items`` must be a sequence of items; a bare ``str``/``bytes`` value is
    rejected (it would otherwise seal one item per character/byte). ``hash_algs``
    co-hashes each item under several content-hash algorithms (empty defaults to
    a single ``sha2-256``); every digest is bound into the in-ciphertext key
    commitment.

    Raises :class:`SealPrepareError` when ``items`` is a bare ``str``/``bytes``
    value, the input carries no items, or the cryptographic seal fails (a
    passphrase that normalizes to the empty string, below-floor Argon2id
    parameters, or an unavailable OS CSPRNG).
    """
    return _prepare_passphrase(
        items=items,
        passphrase=passphrase,
        hash_algs=hash_algs,
        params=params,
        seal_item=_seal_passphrase_fresh,
    )


def _seal_passphrase_fresh(
    content: bytes, passphrase: str, hashes: Mapping[str, bytes], params: Argon2idParams
) -> PassphraseSealedPoeOutput:
    return passphrase_sealed_poe_seal(
        plaintext=content, passphrase=passphrase, hashes=hashes, params=params
    )


def _prepare_passphrase(
    *,
    items: Sequence[bytes | str],
    passphrase: str,
    hash_algs: Sequence[SupportedHashAlg],
    params: PassphraseKdfParams | None,
    seal_item: _PassphraseSealItem,
) -> PreparedPassphraseSeal:
    """The prepare path behind :func:`passphrase_seal_prepare` and its vector
    twin in :mod:`cardanowall.testing`; they differ only in ``seal_item``,
    where the salt and nonce of an item come from."""
    if isinstance(items, (str, bytes, bytearray)):
        raise SealPrepareError(
            SealPrepareError.INVALID_ITEMS,
            "items must be a sequence of items (each bytes or str), not a single "
            "str or bytes value; wrap a lone value in a list, e.g. items=[value]",
        )
    if len(items) == 0:
        raise SealPrepareError(SealPrepareError.NO_ITEMS, "at least one item is required")
    effective_params = params if params is not None else PassphraseKdfParams()
    crypto_params = Argon2idParams(m=effective_params.m, t=effective_params.t, p=effective_params.p)
    resolved_algs = resolve_hash_algs(None, hash_algs)

    prepared_items: list[PreparedPassphraseItem] = []
    for item in items:
        content = bytes(_to_bytes(item))
        # Every digest is bound into the in-ciphertext key commitment, so the
        # envelope commits to exactly the `hashes` map this record will carry.
        hashes: dict[str, bytes] = {alg: _hash_content(content, alg) for alg in resolved_algs}
        try:
            # The salt and the nonce are read back off the envelope returned.
            sealed = seal_item(content, passphrase, hashes, crypto_params)
        except EciesSealedPoeError as e:
            raise SealPrepareError(SealPrepareError.CRYPTO_FAILURE, str(e)) from e
        prepared_items.append(
            PreparedPassphraseItem(
                item_id=sha256(sealed.ciphertext).hex(),
                ciphertext=sealed.ciphertext,
                hashes=tuple(sorted(hashes.items(), key=lambda pair: pair[0].encode("utf-8"))),
                salt=sealed.envelope.salt,
                nonce=sealed.envelope.nonce,
                params=effective_params,
            )
        )

    fingerprint = _fingerprint(_passphrase_document_of(prepared_items))
    return PreparedPassphraseSeal(items=tuple(prepared_items), prepared_sha256=fingerprint)


# ---------------------------------------------------------------------------
# Pure assembly seams
# ---------------------------------------------------------------------------


def _validate_fetch_set_uris(uris: Sequence[str]) -> None:
    """Reject any storage URI that is not a well-formed fetch-set member before
    it is embedded as a record URI. This is the one seam every sealed URI — a
    fresh gateway upload, a resumed receipt, or an air-gapped caller's
    out-of-band URI — flows through on its way into the record, and it enforces
    the exact grammar the canonical validator uses, so no assembled record can
    carry a URI a downstream verifier would reject."""
    for uri in uris:
        if not is_fetch_set_uri(uri):
            raise SealPrepareError(
                SealPrepareError.INVALID_URI,
                f"{uri!r} is not a valid ar:// or ipfs:// fetch-set uri",
            )


def _supersedes_bytes(value: str) -> bytes:
    """Parse a supersedes value into the 32-byte transaction hash the record
    carries."""
    parsed = parse_supersedes_hex(value)
    if parsed is None:
        raise SealPrepareError(
            SealPrepareError.INVALID_SUPERSEDES,
            "supersedes must be the 64-hex transaction hash",
        )
    return parsed


def _recipient_envelope(item: PreparedSealItem) -> EncryptionEnvelope:
    return _envelope_to_wire(item.envelope)


def _passphrase_envelope(item: PreparedPassphraseItem) -> EncryptionEnvelope:
    """The record ``enc`` block of one prepared passphrase item: the scheme-1
    envelope with a ``passphrase`` key path and no slots. The ``params`` map
    emits in canonical-CBOR key order (``m``, ``p``, ``t``) by the encoder."""
    return cast(
        "EncryptionEnvelope",
        {
            "scheme": 1,
            "aead": AEAD_CHACHA20_POLY1305_STREAM64K,
            "nonce": item.nonce,
            "passphrase": {
                "alg": PASSPHRASE_KDF_ARGON2ID,
                "salt": item.salt,
                "params": {"m": item.params.m, "t": item.params.t, "p": item.params.p},
            },
        },
    )


def _record_of(
    prepared: _AnyPreparedSeal, uris: Sequence[str], supersedes: str | None
) -> PoeRecord:
    """Assemble the record of a prepared seal of either kind: one item per
    prepared item, each with its hash map, its one storage URI and the
    envelope its kind of seal carries."""
    prepared_items: Sequence[_PreparedItem] = prepared.items
    if len(uris) != len(prepared_items):
        raise SealPrepareError(
            SealPrepareError.URI_COUNT_MISMATCH,
            f"expected {len(prepared_items)} storage uri(s), one per item, got {len(uris)}",
        )
    _validate_fetch_set_uris(uris)
    supersedes_bytes = _supersedes_bytes(supersedes) if supersedes is not None else None
    envelopes: list[EncryptionEnvelope]
    if isinstance(prepared, PreparedSeal):
        envelopes = [_recipient_envelope(item) for item in prepared.items]
    else:
        envelopes = [_passphrase_envelope(item) for item in prepared.items]
    items: list[Item] = [
        {
            # The artifact's hash map keys by algorithm id verbatim; the wire
            # type's Literal key set is a subset pin, so cast at the boundary
            # rather than re-narrowing every entry.
            "hashes": cast("dict[SupportedHashAlg, bytes]", dict(prepared_item.hashes)),
            "uris": [uri],
            "enc": envelope,
        }
        for prepared_item, uri, envelope in zip(prepared_items, uris, envelopes, strict=True)
    ]
    record: PoeRecord = {"v": 1, "items": items}
    if supersedes_bytes is not None:
        record["supersedes"] = supersedes_bytes
    return record


async def _encode_prepared(
    prepared: _AnyPreparedSeal,
    uris: Sequence[str],
    supersedes: str | None,
    signer: Signer | None,
) -> bytes:
    if signer is not None:
        _assert_signer(signer)
    return await _encode_record(_record_of(prepared, uris, supersedes), signer)


def sealed_record(
    prepared: PreparedSeal,
    uris: Sequence[str],
    supersedes: str | None = None,
) -> PoeRecord:
    """Assemble the Label 309 record from prepared material and the uploaded
    storage URIs — the pure seam air-gapped flows build on.

    ``uris`` must carry exactly one storage URI per prepared item, in item
    order. ``supersedes`` is the 64-hex hash of the transaction this record
    replaces, when any.

    Raises :class:`SealPrepareError` with code ``URI_COUNT_MISMATCH`` on a
    wrong URI count, ``INVALID_URI`` when a storage URI is not a fetch-set
    member, and ``INVALID_SUPERSEDES`` on a malformed supersedes hash.
    """
    return _record_of(prepared, uris, supersedes)


async def encode_sealed_record(
    prepared: PreparedSeal,
    uris: Sequence[str],
    supersedes: str | None = None,
    signer: Signer | None = None,
) -> bytes:
    """Canonical-bytes twin of :func:`sealed_record`: assemble the record and
    encode it, attaching a path-1 COSE_Sign1 first when a signer is supplied.
    Air-gapped flows archive these exact bytes.

    Raises :class:`SealPrepareError`, :class:`~.publish.PublishError`, or an
    encoding error on an assembly, signer, or encoding failure.
    """
    return await _encode_prepared(prepared, uris, supersedes, signer)


def passphrase_sealed_record(
    prepared: PreparedPassphraseSeal,
    uris: Sequence[str],
    supersedes: str | None = None,
) -> PoeRecord:
    """Assemble the Label 309 record from prepared passphrase material and the
    uploaded storage URIs. The arguments and errors are those of
    :func:`sealed_record`.
    """
    return _record_of(prepared, uris, supersedes)


async def encode_passphrase_sealed_record(
    prepared: PreparedPassphraseSeal,
    uris: Sequence[str],
    supersedes: str | None = None,
    signer: Signer | None = None,
) -> bytes:
    """Canonical-bytes twin of :func:`passphrase_sealed_record`; see
    :func:`encode_sealed_record`.
    """
    return await _encode_prepared(prepared, uris, supersedes, signer)


# ---------------------------------------------------------------------------
# Quoting
# ---------------------------------------------------------------------------


def _prepared_quote_request(
    prepared: PreparedSeal, *, signed: bool, supersedes: bool
) -> QuoteInput:
    """The byte counts a prepared seal is priced against.

    The record side is the exact-width upper-bound estimate over the prepared
    shape with a fixed-width Arweave URI placeholder per item (a real
    ``ar://`` URI is always 5 + 43 characters, so the estimate is exact
    before any upload); the storage side is the exact ciphertext total.
    """
    shape = RecordShape(
        items=tuple(
            ItemShape(
                hash_algs=tuple(alg for alg, _ in item.hashes),
                uris=(_arweave_uri_placeholder(),),
                enc=KemEncShape(kem=prepared.kem, recipient_count=len(item.envelope.slots)),
            )
            for item in prepared.items
        ),
        signed=signed,
        supersedes=supersedes,
        merkle=None,
    )
    return QuoteInput(
        record_bytes=estimate_record_bytes(shape),
        recipient_count=sum(len(item.envelope.slots) for item in prepared.items),
        file_sizes=tuple(len(item.ciphertext) for item in prepared.items),
    )


def _passphrase_quote_request(
    prepared: PreparedPassphraseSeal, *, signed: bool, supersedes: str | None
) -> QuoteInput:
    """The byte counts a prepared passphrase seal is priced against.

    Unlike the recipient path (whose slot count feeds a size estimate), a
    passphrase envelope is fixed-shape, so the record side is measured exactly:
    assemble the record over fixed-width ``ar://`` URI placeholders — plus a
    fixed-width path-1 signature placeholder when signed — and canonically
    encode it. A real ``ar://`` URI and a real path-1 COSE_Sign1 are both
    fixed-width, so the measured length is the exact published ``record_bytes``.
    """
    placeholders = [_arweave_uri_placeholder() for _ in prepared.items]
    record = passphrase_sealed_record(prepared, placeholders, supersedes)
    if signed:
        record["sigs"] = [{"cose_sign1": b"\x00" * _COSE_SIGN1_PATH1_BYTES}]
    return QuoteInput(
        # Measuring is not publishing: the placeholders stand for bytes that do
        # not exist yet, so the record is encoded without the publication check.
        record_bytes=len(encode_canonical_cbor(cast("CanonicalCborValue", dict(record)))),
        recipient_count=0,
        file_sizes=tuple(len(item.ciphertext) for item in prepared.items),
    )


def _quote_request_for(
    prepared: _AnyPreparedSeal, *, signed: bool, supersedes: str | None
) -> QuoteInput:
    if isinstance(prepared, PreparedSeal):
        return _prepared_quote_request(prepared, signed=signed, supersedes=supersedes is not None)
    return _passphrase_quote_request(prepared, signed=signed, supersedes=supersedes)


async def _quote_prepared(
    config: ResolvedConfig,
    prepared: _AnyPreparedSeal,
    signer: Signer | None,
    supersedes: str | None,
) -> QuoteResponse:
    if signer is not None:
        _assert_signer(signer)
    return await request_quote(
        config, _quote_request_for(prepared, signed=signer is not None, supersedes=supersedes)
    )


async def quote_prepared_seal(
    config: ResolvedConfig,
    *,
    prepared: PreparedSeal,
    signer: Signer | None = None,
    supersedes: str | None = None,
) -> QuoteResponse:
    """Price a prepared seal without uploading anything — the preview UIs
    show before the user commits to storage. The returned quote may later be
    passed to :func:`submit_sealed` via its ``quote`` argument.

    ``signer`` and ``supersedes`` only affect the price through their
    presence (a signed or superseding record is larger); the signer is not
    invoked.

    Raises a signer-shape or HTTP error.
    """
    return await _quote_prepared(config, prepared, signer, supersedes)


async def quote_prepared_passphrase_seal(
    config: ResolvedConfig,
    *,
    prepared: PreparedPassphraseSeal,
    signer: Signer | None = None,
    supersedes: str | None = None,
) -> QuoteResponse:
    """Price a prepared passphrase seal without uploading anything; see
    :func:`quote_prepared_seal`. The returned quote may later be passed to
    :func:`submit_passphrase_sealed`.
    """
    return await _quote_prepared(config, prepared, signer, supersedes)


# ---------------------------------------------------------------------------
# Phase 2 — submitting a prepared seal
# ---------------------------------------------------------------------------


def _validate_receipts(
    items: Sequence[_PreparedItem], uploaded: Sequence[UploadReceipt]
) -> dict[int, UploadReceipt]:
    """Validate resume receipts against the prepared material, keyed by item
    index. Every field must match — an unknown ``item_id``, a digest or byte
    count that differs from the prepared ciphertext, a URI that is not a valid
    Arweave ``ar://<43-char txid>`` (a sealed ciphertext is always stored on
    Arweave, so the receipt URI is fixed-width — this both rejects a
    hand-crafted URI that would fail canonical validation and keeps the
    pre-upload exact-size quote exact), a duplicate receipt, or a charge that
    is not a whole, non-negative number is rejected outright rather than
    skipped."""
    by_index: dict[int, UploadReceipt] = {}
    # First match wins when two prepared items share an item_id (identical
    # ciphertext): a receipt resolves to the earliest such item, matching the
    # reference SDK's position-based lookup.
    item_index_by_id: dict[str, int] = {}
    for i, item in enumerate(items):
        item_index_by_id.setdefault(item.item_id, i)
    for receipt in uploaded:
        index = item_index_by_id.get(receipt.item_id)
        if index is None:
            raise InvalidUploadReceiptError(
                f"item_id {receipt.item_id} does not belong to the prepared seal"
            )
        item = items[index]
        if bytes(receipt.ciphertext_sha256) != sha256(item.ciphertext):
            raise InvalidUploadReceiptError(
                f"receipt for {receipt.item_id} has a ciphertext_sha256 that does not "
                "match the prepared ciphertext"
            )
        if receipt.bytes != len(item.ciphertext):
            raise InvalidUploadReceiptError(
                f"receipt for {receipt.item_id} declares {receipt.bytes} byte(s), "
                f"prepared ciphertext is {len(item.ciphertext)}"
            )
        if not is_arweave_tx_uri(receipt.uri):
            raise InvalidUploadReceiptError(
                f"receipt for {receipt.item_id} carries {receipt.uri!r}, "
                "not a valid Arweave ar://<43-char txid> uri"
            )
        if index in by_index:
            raise InvalidUploadReceiptError(f"duplicate receipt for {receipt.item_id}")
        charged = receipt.charged_usd_micros
        if charged is not None and not _is_charge(charged):
            raise InvalidUploadReceiptError(
                f"receipt for {receipt.item_id} carries a charge that is not a whole "
                "number of micro-USD"
            )
        # Rebuilt rather than stored as passed: a caller-held bytearray digest
        # must not remain mutable inside the receipts the flow carries onward.
        by_index[index] = UploadReceipt(
            item_id=receipt.item_id,
            uri=receipt.uri,
            ciphertext_sha256=bytes(receipt.ciphertext_sha256),
            bytes=receipt.bytes,
            charged_usd_micros=charged,
        )
    return by_index


def _in_item_order(by_index: dict[int, UploadReceipt]) -> list[UploadReceipt]:
    return [receipt for _, receipt in sorted(by_index.items())]


def _locate_upload_session(
    items: Sequence[_PreparedItem], session: SealedUploadSession | None
) -> tuple[int, str] | None:
    """Find the item an unfinished upload session belongs to, as ``(item index,
    session id)``. A session for an item the prepared seal does not contain is
    refused for the same reason a foreign receipt is: continuing it would store
    bytes this record never references."""
    if session is None:
        return None
    index = next((i for i, item in enumerate(items) if item.item_id == session.item_id), None)
    if index is None:
        raise InvalidUploadReceiptError(
            f"upload session names item_id {session.item_id}, "
            "which does not belong to the prepared seal"
        )
    if not isinstance(session.session_id, str) or session.session_id == "":
        raise InvalidUploadReceiptError(
            f"upload session for {session.item_id} carries no session id"
        )
    return index, session.session_id


def _price_cap(max_usd_micros: int | None, quote: QuoteResponse | None) -> int | None:
    """The most the submit may spend. An explicit ``max_usd_micros`` decides;
    without one, a quote the caller passed in is the price it was shown, so
    that amount is the cap. The quote is read either way, so one whose amount
    is not a price fails the submit before any request is made."""
    shown = None if quote is None else _quoted_usd_micros(quote)
    return shown if max_usd_micros is None else max_usd_micros


def _unfinished_session(item_id: str, error: BaseException) -> SealedUploadSession | None:
    """The session a failed upload left on the gateway for this item, if it
    left one that belongs to it. A source mismatch means the session passed in
    was created for another file, so it is not handed back as something to
    continue."""
    if (
        isinstance(error, ResumableUploadError)
        and error.code == ResumableUploadError.SOURCE_MISMATCH
    ):
        return None
    session_id = session_left_by(error)
    if session_id is None:
        return None
    return SealedUploadSession(item_id=item_id, session_id=session_id)


def _own_bytes(value: object) -> bytes | None:
    """The caller's bytes as bytes that cannot change any more, or ``None``
    when the value is not bytes at all. A ``bytearray`` or a ``memoryview`` is
    copied, once: what is priced, published and handed back must stay the same
    whatever the caller does with its buffer while the call runs."""
    return bytes(value) if isinstance(value, (bytes, bytearray, memoryview)) else None


async def _tell_uploaded(on_uploaded: OnUploaded, receipt: UploadReceipt) -> None:
    result = on_uploaded(receipt)
    # Accept both a plain callback and one that returns an awaitable (a
    # database write, for instance), as the signer is accepted.
    if inspect.isawaitable(result):
        await result


async def _submit_prepared(
    config: ResolvedConfig,
    prepared: _AnyPreparedSeal,
    *,
    signer: Signer | None,
    max_usd_micros: int | None,
    quote: QuoteResponse | None,
    supersedes: str | None,
    chunk_bytes: int | None,
    uploaded: Sequence[UploadReceipt],
    upload_session: SealedUploadSession | None,
    record_bytes: bytes | bytearray | memoryview | None,
    on_uploaded: OnUploaded | None,
    on_upload_session: OnUploadSession | None,
) -> SealedSubmission:
    """Submit a prepared seal of either kind: quote → per item a price-cap
    check and the upload of its ciphertext (skipping items covered by validated
    receipts, continuing an unfinished session, reporting each new receipt) → quote
    refresh if an upload outlived the price lock → price-cap check against
    what was charged → encode (optionally sign), or take the record bytes the
    caller passed → publish.

    Every failure is a :class:`SubmitSealedError` holding the prepared seal
    and the work done so far, so nothing already paid for is lost with the
    error.
    """
    items: Sequence[_PreparedItem] = prepared.items
    given_record = _own_bytes(record_bytes)
    # The session the caller passed in, for as long as it is still the way to
    # finish its item: until that item is stored, or the gateway says the
    # session is gone. Every failure before that hands it back, also one that
    # happens long before the first upload.
    passed_session: SealedUploadSession | None = None

    def failed(
        cause: BaseException,
        *,
        uploads: Sequence[UploadReceipt],
        unfinished: SealedUploadSession | None = None,
        record: bytes | None = None,
    ) -> SubmitSealedError:
        return SubmitSealedError(
            cause,
            prepared=prepared,
            uploads=uploads,
            upload_session=passed_session if passed_session is not None else unfinished,
            record_bytes=record if record is not None else given_record,
        )

    # Everything that can be checked without the network fails before a quote
    # is requested: the session and the receipts first, so that a fault in the
    # rest still hands them back, then the signer shape, the supersedes format,
    # the price cap and the record bytes.
    resumed: dict[int, UploadReceipt] = {}
    try:
        session = _locate_upload_session(items, upload_session)
        if session is not None:
            passed_session = SealedUploadSession(
                item_id=items[session[0]].item_id, session_id=session[1]
            )
        resumed = _validate_receipts(items, uploaded)
        # An item that has its receipt is stored: its session has nothing left
        # to do.
        if session is not None and session[0] in resumed:
            passed_session = None
        if signer is not None:
            _assert_signer(signer)
        if supersedes is not None:
            _supersedes_bytes(supersedes)
        price_cap = _price_cap(max_usd_micros, quote)
        if record_bytes is not None:
            if given_record is None:
                raise TypeError("record_bytes must be bytes, a bytearray or a memoryview")
            if len(resumed) < len(items):
                raise InvalidUploadReceiptError(
                    "record bytes are published as they are, which takes a receipt for every item"
                )
        # Record bytes that already exist are priced by their own length.
        quote_request = (
            _quote_request_for(prepared, signed=signer is not None, supersedes=supersedes)
            if given_record is None
            else replace(
                _quote_request_for(prepared, signed=False, supersedes=None),
                record_bytes=len(given_record),
            )
        )
    except Exception as cause:
        raise failed(cause, uploads=_in_item_order(resumed)) from cause

    # A caller-passed preview is consumed only while it is still comfortably
    # inside its TTL; anything else re-quotes so the publish never races the
    # gateway's expiry check. The cap applies to whichever quote is used: before
    # each upload, together with what the uploads so far were charged, and once
    # more before the publish.
    try:
        if quote is not None and _quote_is_fresh(quote):
            active_quote = cast("QuoteResponse", dict(quote))
        else:
            active_quote = await request_quote(config, quote_request)
    except Exception as cause:
        raise failed(cause, uploads=_in_item_order(resumed)) from cause

    def tell_session(item: _PreparedItem) -> OnSessionCreated | None:
        if on_upload_session is None:
            return None
        return lambda session_id: on_upload_session(
            SealedUploadSession(item_id=item.item_id, session_id=session_id)
        )

    uploads: list[UploadReceipt] = []
    for index, item in enumerate(items):
        earlier = resumed.pop(index, None)
        if earlier is not None:
            uploads.append(earlier)
            continue
        # What the uploads before this one were charged may leave no room for the
        # files still to come and the publish. Nothing further is stored for one
        # that cannot happen.
        stored_so_far = {**dict(enumerate(uploads)), **resumed}
        try:
            _enforce_max_usd_micros(
                price_cap,
                quote=active_quote,
                files=[
                    FileToStore(
                        len(each.ciphertext),
                        receipt.charged_usd_micros
                        if (receipt := stored_so_far.get(at)) is not None
                        else None,
                    )
                    for at, each in enumerate(items)
                ],
            )
        except Exception as cause:
            uploads.extend(_in_item_order(resumed))
            raise failed(cause, uploads=uploads) from cause
        continued = session[1] if session is not None and session[0] == index else None
        try:
            stored = await upload_resumable(
                config,
                source=item.ciphertext,
                chunk_bytes=chunk_bytes,
                session_id=continued,
                # An item's id is the digest of its ciphertext, so a session
                # that was created for other bytes is refused before it is
                # touched.
                expected_sha256=item.item_id,
                # The goal is the stored ciphertext, not that particular session.
                when_session_gone="restart",
                on_session_created=tell_session(item),
            )
        except Exception as cause:
            # What became of the passed-in session is now what its upload says.
            if continued is not None:
                passed_session = None
            # Receipts for later items were validated but not yet folded into
            # the ordered list; hand back every completed upload.
            uploads.extend(_in_item_order(resumed))
            raise failed(
                cause, uploads=uploads, unfinished=_unfinished_session(item.item_id, cause)
            ) from cause
        if continued is not None:
            passed_session = None
        receipt = UploadReceipt(
            item_id=item.item_id,
            uri=stored["uri"],
            ciphertext_sha256=sha256(item.ciphertext),
            bytes=len(item.ciphertext),
            charged_usd_micros=stored.get("charged_usd_micros"),
        )
        uploads.append(receipt)
        if on_uploaded is not None:
            # Told before anything else is sent, so a caller that persists the
            # receipt here has it even if the process dies during the next step.
            # Nothing is awaited between the gateway's answer and this call: a
            # task cancelled at an await in between would take the receipt of
            # a paid upload with it.
            try:
                await _tell_uploaded(on_uploaded, receipt)
            except Exception as cause:
                # The upload this receipt stands for is paid: it goes back with
                # the others, and nothing further is sent.
                uploads.extend(_in_item_order(resumed))
                raise failed(cause, uploads=uploads) from cause

    record: bytes | None = None
    try:
        # A large upload can outlive the price lock; publish only against a
        # live one, and only when storage plus the publish stay under the cap.
        active_quote = await _quote_to_publish_with(
            config,
            uploaded_under=active_quote,
            quote_request=quote_request,
            max_usd_micros=price_cap,
            charges=[receipt.charged_usd_micros for receipt in uploads],
        )
        uris = tuple(receipt.uri for receipt in uploads)
        # Bytes that were assembled before are published as they are.
        # Assembling them again could give other bytes (a signer need not sign
        # the same way twice), and with them a second record.
        record = (
            given_record
            if given_record is not None
            else await _encode_prepared(prepared, uris, supersedes, signer)
        )
        response = await submit_record(config, record=record, quote_id=active_quote["quote_id"])
    except Exception as cause:
        raise failed(cause, uploads=uploads, record=record) from cause

    return SealedSubmission(
        response=response,
        record_bytes=record,
        uris=uris,
        uploads=tuple(uploads),
        quote=active_quote,
    )


async def submit_sealed(
    config: ResolvedConfig,
    *,
    prepared: PreparedSeal,
    signer: Signer | None = None,
    max_usd_micros: int | None = None,
    quote: QuoteResponse | None = None,
    supersedes: str | None = None,
    chunk_bytes: int | None = None,
    uploaded: Sequence[UploadReceipt] = (),
    upload_session: SealedUploadSession | None = None,
    record_bytes: bytes | bytearray | memoryview | None = None,
    on_uploaded: OnUploaded | None = None,
    on_upload_session: OnUploadSession | None = None,
) -> SealedSubmission:
    """Phase 2 of the recipient path: submit a :class:`PreparedSeal`.

    - ``max_usd_micros``: refuse to publish when the price exceeds this many
      USD micro-cents (1 USD = 1,000,000). The cap is a promise about what
      gets spent, and it is checked before each step that spends. Before each
      ciphertext, against what storage was charged so far, plus a forecast for
      the ciphertexts still to come (their share, by size, of the storage part
      of the quote), plus what the publish will charge (the network and service
      parts of the quote it consumes): see :func:`price_while_storing`. And
      before the publish, against what storing every item was charged plus what
      the publish charges: see :func:`price_after_storing`. One upload can still
      cost more than was forecast for it: the gateway names its charge only
      afterwards, and nothing further is spent.
    - ``quote``: a preview from :func:`quote_prepared_seal`. It is used while
      it is fresh and replaced by a new one when it is not. Unless
      ``max_usd_micros`` is given, its amount is also the most the submit will
      spend: a replacement quote that costs more raises
      :class:`MaxUsdExceededError` and nothing is uploaded or published.
    - ``uploaded``: receipts of ciphertexts an earlier call already stored
      (:attr:`SubmitSealedError.uploads`); those items are not sent again.
    - ``upload_session``: the chunked upload an earlier call left unfinished
      (:attr:`SubmitSealedError.upload_session`); its item continues from the
      chunks the gateway already holds. A session the gateway no longer knows
      is not an error: the item is uploaded afresh. A session that turns out
      to have been opened for other bytes is an error, and nothing is sent to
      it.
    - ``record_bytes``: the record bytes an earlier call had assembled and
      could not publish (:attr:`SubmitSealedError.record_bytes`). When given,
      exactly these bytes are published: nothing is uploaded, assembled or
      signed, and ``signer`` and ``supersedes`` are not consulted. Every item
      needs its receipt in ``uploaded``, since the record already names where
      each ciphertext is. A new quote is taken for the bytes and held to the
      same cap. Passing them is what keeps a retry from publishing a second,
      different record when the first publish got through and only its answer
      was lost.
    - ``on_uploaded``: called with the receipt of each ciphertext this call
      stores, right after its upload is final and before the next upload or
      the publish starts, in item order (not for receipts passed in through
      ``uploaded``). It may return an awaitable, which is awaited. A caller
      that persists each receipt here loses no paid upload even if the process
      is killed or the task is cancelled. If it raises, nothing more is
      uploaded or published, and the error carries every receipt so far, that
      one included.
    - ``on_upload_session``: called when a ciphertext large enough to travel in
      chunks has its upload session on the gateway, before the first chunk is
      sent (not for the session passed in as ``upload_session``). It may return
      an awaitable, which is awaited. A caller that persists the session here
      can continue a long upload after the process was killed in the middle of
      it, by passing it back as ``upload_session``; it has served its purpose
      once ``on_uploaded`` reports the same ``item_id``. If it raises, nothing
      more is sent, and the error names the session.

    Raises :class:`SubmitSealedError`. The retry is the same call with what
    the error holds added: ``uploaded=error.uploads``,
    ``upload_session=error.upload_session`` and
    ``record_bytes=error.record_bytes``.

    A cancelled task raises ``asyncio.CancelledError`` as it is, not a
    :class:`SubmitSealedError`. The receipts ``on_uploaded`` was given are then
    all there is to continue from, together with the prepared seal the caller
    holds.
    """
    return await _submit_prepared(
        config,
        prepared,
        signer=signer,
        max_usd_micros=max_usd_micros,
        quote=quote,
        supersedes=supersedes,
        chunk_bytes=chunk_bytes,
        uploaded=uploaded,
        upload_session=upload_session,
        record_bytes=record_bytes,
        on_uploaded=on_uploaded,
        on_upload_session=on_upload_session,
    )


async def submit_passphrase_sealed(
    config: ResolvedConfig,
    *,
    prepared: PreparedPassphraseSeal,
    signer: Signer | None = None,
    max_usd_micros: int | None = None,
    quote: QuoteResponse | None = None,
    supersedes: str | None = None,
    chunk_bytes: int | None = None,
    uploaded: Sequence[UploadReceipt] = (),
    upload_session: SealedUploadSession | None = None,
    record_bytes: bytes | bytearray | memoryview | None = None,
    on_uploaded: OnUploaded | None = None,
    on_upload_session: OnUploadSession | None = None,
) -> SealedSubmission:
    """Phase 2 of the passphrase path: submit a
    :class:`PreparedPassphraseSeal`. The arguments, the result, the error and
    the retry are those of :func:`submit_sealed`.
    """
    return await _submit_prepared(
        config,
        prepared,
        signer=signer,
        max_usd_micros=max_usd_micros,
        quote=quote,
        supersedes=supersedes,
        chunk_bytes=chunk_bytes,
        uploaded=uploaded,
        upload_session=upload_session,
        record_bytes=record_bytes,
        on_uploaded=on_uploaded,
        on_upload_session=on_upload_session,
    )


# ---------------------------------------------------------------------------
# One-shot wrappers
# ---------------------------------------------------------------------------

_Seal = TypeVar("_Seal", PreparedSeal, PreparedPassphraseSeal)


class _Progress(TypedDict):
    """What a retried one-shot call hands to the submit, by argument name."""

    uploaded: Sequence[UploadReceipt]
    upload_session: SealedUploadSession | None
    record_bytes: bytes | None


_NO_PROGRESS: _Progress = {"uploaded": (), "upload_session": None, "record_bytes": None}


def _resume_from(
    retry: SubmitSealedError | None, kind: type[_Seal]
) -> tuple[_Seal, _Progress] | None:
    """What a one-shot call takes over from the failed call it retries:
    nothing when it is the first try, or when the earlier one failed before it
    had sealed. A seal of the other kind cannot be this call's, and is refused
    with everything the error held still attached."""
    if retry is None or retry.prepared is None:
        return None
    if not isinstance(retry.prepared, kind):
        raise SubmitSealedError(
            TypeError("retry holds a prepared seal of the other kind"),
            prepared=retry.prepared,
            uploads=retry.uploads,
            upload_session=retry.upload_session,
            record_bytes=retry.record_bytes,
        )
    return retry.prepared, {
        "uploaded": retry.uploads,
        "upload_session": retry.upload_session,
        "record_bytes": retry.record_bytes,
    }


class PublishSealedInput(TypedDict, total=False):
    """Keyword arguments of :py:meth:`PoeNamespace.publish_sealed`.

    The helper quotes internally from the exact-width record-size estimate;
    there is no caller-supplied quote id.
    """

    items: Sequence[bytes | str]  # required
    recipients: Sequence[bytes]  # required
    # The content-hash algorithms each item is co-hashed under (empty defaults
    # to a single sha2-256); every digest is bound into the slots MAC.
    hash_algs: Sequence[SupportedHashAlg]
    kem: SupportedKem
    signer: Signer
    # Refuse to publish when the price exceeds this many USD micro-cents
    # (1 USD = 1,000,000).
    max_usd_micros: int
    # The 64-hex transaction hash of the record this one supersedes.
    supersedes: str
    chunk_bytes: int
    # The error an earlier call with these same arguments raised. The call
    # then goes on from where that one stopped instead of starting over.
    retry: SubmitSealedError


async def publish_sealed(
    config: ResolvedConfig,
    *,
    items: Sequence[bytes | str],
    recipients: Sequence[bytes],
    hash_algs: Sequence[SupportedHashAlg] = (),
    kem: SupportedKem = "mlkem768x25519",
    signer: Signer | None = None,
    max_usd_micros: int | None = None,
    supersedes: str | None = None,
    chunk_bytes: int | None = None,
    retry: SubmitSealedError | None = None,
) -> SealedSubmission:
    """One-shot sealed publish: :func:`seal_prepare` followed by
    :func:`submit_sealed`.

    ``hash_algs`` co-hashes each item under several content-hash algorithms
    (empty defaults to a single ``sha2-256``).

    ``retry`` is the error an earlier call with these same arguments raised.
    The call then goes on from where that one stopped instead of starting
    over: it does not seal again, skips the uploads that finished, continues
    the one that was cut short, and publishes the record as it was assembled
    if it got that far. Every other argument must be what it was.

    Raises :class:`SubmitSealedError`. Because the prepared seal exists only
    inside this call, the error is where it comes back out, and the retry is
    the same call with the error added::

        publish = functools.partial(
            client.poe.publish_sealed, items=items, recipients=recipients, signer=signer
        )
        try:
            submission = await publish()
        except SubmitSealedError as error:
            submission = await publish(retry=error)

    Calling it again without ``retry`` would seal anew and pay for the storage
    of a second ciphertext. A retry that has to outlive the process uses the
    two phases: it persists the prepared seal first, then the receipts.

    A cancelled task raises ``asyncio.CancelledError`` as it is, and the seal
    made inside this call and the receipts of what it stored are gone with it.
    A caller that may cancel (a timeout around the call, a task group that
    stops its tasks) uses the two phases instead: :func:`seal_prepare`, then
    :func:`submit_sealed` with ``on_uploaded``, which is given each receipt
    before anything else is awaited.
    """
    earlier = _resume_from(retry, PreparedSeal)
    if earlier is None:
        try:
            prepared = seal_prepare(
                items=items, recipients=recipients, kem=kem, hash_algs=hash_algs
            )
        except Exception as cause:
            raise SubmitSealedError(cause) from cause
        progress = _NO_PROGRESS
    else:
        prepared, progress = earlier
    return await submit_sealed(
        config,
        prepared=prepared,
        signer=signer,
        max_usd_micros=max_usd_micros,
        supersedes=supersedes,
        chunk_bytes=chunk_bytes,
        **progress,
    )


class PublishPassphraseSealedInput(TypedDict, total=False):
    """Keyword arguments of :py:meth:`PoeNamespace.publish_passphrase_sealed`.

    The helper quotes internally from the exact build-and-measure record size;
    there is no caller-supplied quote id.
    """

    items: Sequence[bytes | str]  # required
    passphrase: str  # required
    hash_algs: Sequence[SupportedHashAlg]
    params: PassphraseKdfParams
    signer: Signer
    # Refuse to publish when the price exceeds this many USD micro-cents
    # (1 USD = 1,000,000).
    max_usd_micros: int
    # The 64-hex transaction hash of the record this one supersedes.
    supersedes: str
    chunk_bytes: int
    # The error an earlier call with these same arguments raised; see
    # PublishSealedInput.
    retry: SubmitSealedError


async def publish_passphrase_sealed(
    config: ResolvedConfig,
    *,
    items: Sequence[bytes | str],
    passphrase: str,
    hash_algs: Sequence[SupportedHashAlg] = (),
    params: PassphraseKdfParams | None = None,
    signer: Signer | None = None,
    max_usd_micros: int | None = None,
    supersedes: str | None = None,
    chunk_bytes: int | None = None,
    retry: SubmitSealedError | None = None,
) -> SealedSubmission:
    """One-shot passphrase publish: :func:`passphrase_seal_prepare` followed by
    :func:`submit_passphrase_sealed`.

    Raises :class:`SubmitSealedError`. Retry with the same arguments and the
    error added, as with :func:`publish_sealed`, so that nothing is sealed,
    stored or published twice::

        publish = functools.partial(
            client.poe.publish_passphrase_sealed, items=items, passphrase=passphrase
        )
        try:
            submission = await publish()
        except SubmitSealedError as error:
            submission = await publish(retry=error)

    A cancelled task raises ``asyncio.CancelledError`` as it is, and the seal
    and the receipts are gone with it. A caller that may cancel uses the two
    phases instead: :func:`passphrase_seal_prepare`, then
    :func:`submit_passphrase_sealed` with ``on_uploaded``.
    """
    earlier = _resume_from(retry, PreparedPassphraseSeal)
    if earlier is None:
        try:
            prepared = passphrase_seal_prepare(
                items=items, passphrase=passphrase, hash_algs=hash_algs, params=params
            )
        except Exception as cause:
            raise SubmitSealedError(cause) from cause
        progress = _NO_PROGRESS
    else:
        prepared, progress = earlier
    return await submit_passphrase_sealed(
        config,
        prepared=prepared,
        signer=signer,
        max_usd_micros=max_usd_micros,
        supersedes=supersedes,
        chunk_bytes=chunk_bytes,
        **progress,
    )


# ---------------------------------------------------------------------------
# base64url (RFC 4648 §5, unpadded)
# ---------------------------------------------------------------------------

_BASE64URL_ALPHABET_RE = re.compile(r"[A-Za-z0-9_-]*")


def _base64url_encode(data: bytes) -> str:
    """Unpadded base64url of a byte string."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _base64url_decode(text: str) -> bytes | None:
    """Strict unpadded-base64url decode: rejects padding, characters outside
    the alphabet, an impossible remainder length, and non-canonical trailing
    bits (so every byte string has exactly one accepted encoding).

    The trailing-bit rule is enforced by round-trip: a decode whose canonical
    re-encoding differs from the input carried non-zero trailing bits.
    """
    if _BASE64URL_ALPHABET_RE.fullmatch(text) is None or len(text) % 4 == 1:
        return None
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if _base64url_encode(raw) != text:
        return None
    return raw


def _is_lowercase_hex(text: str, length: int) -> bool:
    """Whether ``text`` is exactly ``length`` lowercase-hex characters."""
    return len(text) == length and all("0" <= ch <= "9" or "a" <= ch <= "f" for ch in text)


__all__ = [
    "PREPARED_PASSPHRASE_SEAL_JSON_VERSION",
    "PREPARED_SEAL_JSON_VERSION",
    "InvalidUploadReceiptError",
    "OnUploadSession",
    "OnUploaded",
    "PassphraseKdfParams",
    "PreparedPassphraseItem",
    "PreparedPassphraseSeal",
    "PreparedSeal",
    "PreparedSealItem",
    "PreparedSealJsonError",
    "PublishPassphraseSealedInput",
    "PublishSealedInput",
    "SealPrepareError",
    "SealedSubmission",
    "SealedUploadSession",
    "SubmitSealedError",
    "UploadReceipt",
    "encode_passphrase_sealed_record",
    "encode_sealed_record",
    "passphrase_seal_prepare",
    "passphrase_sealed_record",
    "publish_passphrase_sealed",
    "publish_sealed",
    "quote_prepared_passphrase_seal",
    "quote_prepared_seal",
    "seal_prepare",
    "sealed_record",
    "submit_passphrase_sealed",
    "submit_sealed",
]
