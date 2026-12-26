"""High-level publish helpers — collapse the quote + uploads + publish flow
into single calls for the common shapes:

1. :py:meth:`PoeNamespace.publish_content` — anchor a single content blob by
   its ``sha2-256`` (or ``blake2b-256``) digest. No Arweave, no /uploads —
   the record is constructed entirely client-side and posted directly to
   /publish against a caller-supplied quote.

2. :py:meth:`PoeNamespace.publish_prehashed` — the caller already holds the
   digest(s).

3. :py:meth:`PoeNamespace.publish_merkle` — anchor an arbitrary number of
   leaf hashes under a single RFC 9162 §2.1.1 root, with the leaves-list
   CBOR uploaded to Arweave. The helper quotes internally from the
   exact-width record-size estimate, enforces the caller's price cap, and
   refreshes the price lock when the upload outlived it.

A quote and a publish are each sent once: the SDK never repeats them. A helper
that gets its own quote sends no ``Idempotency-Key`` on the publish: a retry
carries a new ``quote_id``, so its body differs and a key could only produce a
conflict, while without one the gateway deduplicates on the record bytes.

The sealed-PoE flow lives in :mod:`cardanowall.client.sealed`: the two-phase
``seal_prepare`` / ``submit_sealed`` pair plus the one-shot
``publish_sealed`` wrapper.

Signer architecture: the SDK does NOT hold identity keys (privacy contract
in ``off_host_sign.py``). The helpers take an optional :class:`Signer` that
owns the Ed25519 private key (in-memory PyNaCl, AWS KMS, GCP HSM, ...). The
SDK never sees the private key — it builds the canonical-CBOR
``Sig_structure`` and hands the bytes to the signer.

Parity twin: the publish helpers in ``@cardanowall/sdk-ts``.
"""

from __future__ import annotations

import inspect
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol, TypedDict, cast, runtime_checkable

from cardanowall._crypto.hash import blake2b_256, sha256
from cardanowall._crypto.merkle_leaves_list import encode_leaves_list
from cardanowall._crypto.merkle_sha2_256 import merkle_sha2_256_root
from cardanowall._crypto.sealed_poe import (
    SealedEnvelope as _SealedEnvelopeDataclass,
)
from cardanowall.estimate import MerkleShape, RecordShape, estimate_record_bytes
from cardanowall.poe_standard import (
    EncryptionEnvelope,
    Item,
    MerkleCommit,
    PoeRecord,
    encode_poe_record,
    is_fetch_set_uri,
)

from .max_usd_exceeded_error import MaxUsdExceededError
from .off_host_sign import assemble_cose_sign1, prepare_sig_structure
from .poe_wire import QuoteInput, request_quote, submit_record
from .resumable_upload import _is_charge, upload_resumable
from .transport import ResolvedConfig
from .types import (
    PoeStatus,
    PublishResponse,
    QuoteResponse,
)

_ED25519_PUBLIC_KEY_LENGTH = 32
_ED25519_SIGNATURE_LENGTH = 64
_LEAF_DIGEST_LENGTH = 32
# `supersedes` is the hash of the superseded transaction: exactly 64 hex
# characters and nothing else.
_SUPERSEDES_HEX_RE = re.compile(r"[0-9a-fA-F]{64}")

# An Arweave transaction id is always 43 base64url characters, so a not-yet-
# minted `ar://<tx>` URI has a fixed final width. Charging a placeholder of
# exactly that width in a pre-upload record-size estimate keeps the quoted
# `record_bytes` an upper bound of the published record.
_ARWEAVE_TX_ID_CHARS = 43

# The quote-expiry safety margin: a quote expiring within this window is
# refreshed rather than raced against the gateway's TTL check at consume time.
_QUOTE_EXPIRY_SKEW_SECONDS = 30

SupportedHashAlg = Literal["sha2-256", "blake2b-256"]

# KEM selector for sealed-PoE. Defaults to the post-quantum-safe X-Wing hybrid;
# 'x25519' is the explicit classical opt-out. Mirrors the TS PublishSealedInput.kem.
SupportedKem = Literal["x25519", "mlkem768x25519"]


SignerCallback = Callable[[bytes], Awaitable[bytes]] | Callable[[bytes], bytes]


@runtime_checkable
class Signer(Protocol):
    """Pluggable Ed25519 signer for the high-level publish helpers.

    ``signer_pubkey`` MUST be the 32-byte raw Ed25519 public key.

    ``sign(sig_structure_bytes)`` receives the canonical-CBOR
    ``[ "Signature1", protected_bytes, h'' (empty external_aad), to_sign ]``
    bytes and MUST return a 64-byte raw Ed25519 signature (NOT a DER-encoded
    one). May be a coroutine; the helpers ``await`` if needed. Byte-identical
    to the input accepted by AWS KMS ``Sign`` for Ed25519 keys.
    """

    @property
    def signer_pubkey(self) -> bytes: ...

    def sign(self, sig_structure_bytes: bytes, /) -> bytes | Awaitable[bytes]: ...


class PublishError(Exception):
    """Raised when the publish helpers receive malformed input.

    ``code`` discriminator values:

    - ``"INVALID_SIGNER_PUBKEY"`` — ``signer.signer_pubkey`` is not 32 bytes.
    - ``"INVALID_SIGNER_SIGNATURE"`` — ``signer.sign()`` returned wrong-length bytes.
    - ``"INVALID_LEAVES"`` — leaves array is empty or wrong-shaped.
    - ``"INVALID_DIGEST"`` — supplied hex digest is wrong length / non-hex.
    - ``"INVALID_RECIPIENT"`` — recipient public key is wrong length.
    - ``"UNSUPPORTED_HASH_ALG"`` — hash algorithm not registered.
    - ``"INVALID_QUOTE_AMOUNT"`` — a quote is not in USD, or its ``amount`` is
      not a string of decimal digits, so it cannot be compared with a price
      cap.
    - ``"INVALID_SUPERSEDES"`` — ``supersedes`` was not the 64-hex hash of the
      superseded transaction.
    - ``"INVALID_URI"`` — a content/mirror URI is not a well-formed member of
      the record's ``{ar://, ipfs://}`` fetch set.
    """

    INVALID_SIGNER_PUBKEY = "INVALID_SIGNER_PUBKEY"
    INVALID_SIGNER_SIGNATURE = "INVALID_SIGNER_SIGNATURE"
    INVALID_LEAVES = "INVALID_LEAVES"
    INVALID_DIGEST = "INVALID_DIGEST"
    INVALID_RECIPIENT = "INVALID_RECIPIENT"
    UNSUPPORTED_HASH_ALG = "UNSUPPORTED_HASH_ALG"
    INVALID_QUOTE_AMOUNT = "INVALID_QUOTE_AMOUNT"
    INVALID_SUPERSEDES = "INVALID_SUPERSEDES"
    INVALID_URI = "INVALID_URI"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


class PublishContentInput(TypedDict, total=False):
    content: bytes | str  # required
    quote_id: str  # required — UUID from POST /poe/quote
    hash_alg: SupportedHashAlg
    # Additional content-hash algorithms co-hashed into the item's `hashes`
    # map, unioned with `hash_alg` in first-seen order (dedup, default
    # sha2-256). A single algorithm encodes identically to before co-hashing.
    hash_algs: Sequence[SupportedHashAlg]
    # Optional retrieval URIs for the anchored content, each a member of the
    # `{ar://, ipfs://}` fetch set (already-pinned public content — a hash-only
    # record omits them).
    uris: Sequence[str]
    # The 64-hex transaction hash of the record this one supersedes.
    supersedes: str
    signer: Signer
    idempotency_key: str


class PublishPrehashedInput(TypedDict, total=False):
    """Caller-supplied digest map for :py:meth:`PoeNamespace.publish_prehashed`.

    ``hashes`` is keyed by Label 309 algorithm id (``sha2-256``, ``blake2b-256``).
    At least one entry is required; values are hex-encoded digests of the
    expected byte length (32 bytes / 64 hex chars for both registered v1
    algorithms).
    """

    hashes: dict[SupportedHashAlg, str]  # required
    quote_id: str  # required — UUID from POST /poe/quote
    # Optional retrieval URIs, each a member of the `{ar://, ipfs://}` fetch set.
    uris: Sequence[str]
    # The 64-hex transaction hash of the record this one supersedes.
    supersedes: str
    signer: Signer
    idempotency_key: str


class PublishMerkleInput(TypedDict, total=False):
    """Keyword arguments of :py:meth:`PoeNamespace.publish_merkle`.

    The helper quotes internally from the exact-width record-size estimate;
    there is no caller-supplied quote id.
    """

    leaves: list[bytes | str]  # required
    hash_alg: Literal["sha2-256"]
    # The advisory `leaf_alg` written into the uploaded leaves-list, naming
    # how the leaves were computed (e.g. 'sha2-256'). Omitted when the leaves
    # carry no such claim (pass-through digests computed elsewhere).
    leaf_alg: str
    # The 64-hex transaction hash of the record this batch supersedes.
    supersedes: str
    signer: Signer
    # Refuse to publish when the price exceeds this many USD micro-cents
    # (1 USD = 1,000,000).
    max_usd_micros: int
    # Requested chunk size when the leaves-list exceeds the single-shot
    # threshold and is uploaded as a resumable session; the server clamps it
    # to its max_chunk_bytes.
    chunk_bytes: int


class PublishMerkleResponse(TypedDict):
    id: str
    tx_hash: str | None
    status: PoeStatus
    root: str
    leaf_count: int
    ar_uri: str
    # The exact canonical-CBOR record bytes that were published — archive
    # them (e.g. as `record_hex` in a receipt).
    record_bytes: bytes
    # Account balance after the debit, USD micro-cents (decimal string).
    balance_after_usd_micros: str


def _to_bytes(content: bytes | str) -> bytes:
    if isinstance(content, str):
        return content.encode("utf-8")
    return content


def _hex_to_bytes(hex_str: str, *, error_code: str = PublishError.INVALID_DIGEST) -> bytes:
    """Decode a hex string, raising :class:`PublishError` with the caller's
    code on malformed input. A precomputed content digest is an
    ``INVALID_DIGEST``; a Merkle leaf hash is an ``INVALID_LEAVES``."""
    try:
        return bytes.fromhex(hex_str)
    except ValueError as e:
        raise PublishError(error_code, f"invalid hex: {e}") from e


def _hash_content(content: bytes, alg: SupportedHashAlg) -> bytes:
    if alg == "sha2-256":
        return sha256(content)
    if alg == "blake2b-256":
        return blake2b_256(content)
    raise PublishError(
        PublishError.UNSUPPORTED_HASH_ALG,
        f"hash_alg must be 'sha2-256' or 'blake2b-256', got {alg!r}",
    )


def resolve_hash_algs(
    primary: SupportedHashAlg | None,
    extra: Sequence[SupportedHashAlg],
) -> list[SupportedHashAlg]:
    """Resolve the effective co-hash algorithm set from a primary choice plus
    any extra algorithms: the union in first-seen order, deduplicated by wire
    id, defaulting to a single ``sha2-256`` when both are empty. A single
    algorithm therefore encodes identically to the pre-co-hash behaviour."""
    out: list[SupportedHashAlg] = []
    for alg in ([primary] if primary is not None else []) + list(extra):
        if alg not in out:
            out.append(alg)
    if not out:
        out.append("sha2-256")
    return out


def parse_supersedes_hex(value: str) -> bytes | None:
    """Parse a ``supersedes`` value into the 32-byte transaction hash the record
    carries, or ``None`` when it is not exactly 64 hex characters. Shared by
    every producer path so ``supersedes`` validation is identical across the
    SDK.

    The grammar is checked before decoding because ``bytes.fromhex`` skips
    whitespace: a padded value would otherwise pass in one SDK and fail in
    another."""
    if _SUPERSEDES_HEX_RE.fullmatch(value) is None:
        return None
    return bytes.fromhex(value)


def _resolve_supersedes(supersedes: str | None) -> bytes | None:
    """Parse an optional ``supersedes`` value into record bytes, mapping a
    malformed value to :class:`PublishError` with code ``INVALID_SUPERSEDES``."""
    if supersedes is None:
        return None
    parsed = parse_supersedes_hex(supersedes)
    if parsed is None:
        raise PublishError(
            PublishError.INVALID_SUPERSEDES,
            "supersedes must be the 64-hex transaction hash",
        )
    return parsed


def _validate_uris(uris: Sequence[str] | None) -> list[str] | None:
    """Validate an optional URI list against the fetch set, returning it
    unchanged when every entry is well-formed. The per-URI grammar is the SAME
    strict :func:`cardanowall.poe_standard.is_fetch_set_uri` the canonical record
    validator enforces, so a producer can never emit a record a verifier would
    reject on its content URIs."""
    if uris is None:
        return None
    resolved = list(uris)
    for uri in resolved:
        if not is_fetch_set_uri(uri):
            raise PublishError(
                PublishError.INVALID_URI,
                f"{uri!r} is not a valid ar:// or ipfs:// fetch-set uri",
            )
    return resolved


def _assert_signer(signer: Signer) -> bytes:
    if (
        not isinstance(signer.signer_pubkey, (bytes, bytearray))
        or len(signer.signer_pubkey) != _ED25519_PUBLIC_KEY_LENGTH
    ):
        raise PublishError(
            PublishError.INVALID_SIGNER_PUBKEY,
            f"signer.signer_pubkey must be {_ED25519_PUBLIC_KEY_LENGTH} bytes",
        )
    if not callable(signer.sign):
        raise PublishError(
            PublishError.INVALID_SIGNER_PUBKEY,
            "signer.sign must be callable",
        )
    return bytes(signer.signer_pubkey)


async def _invoke_signer(signer: Signer, sig_structure_bytes: bytes) -> bytes:
    result = signer.sign(sig_structure_bytes)
    # Accept both sync and async signers — KMS clients are typically async,
    # in-memory ones are sync.
    if inspect.isawaitable(result):
        sig = await result
    else:
        sig = result
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != _ED25519_SIGNATURE_LENGTH:
        length_repr = str(len(sig)) if isinstance(sig, (bytes, bytearray)) else "unknown"
        raise PublishError(
            PublishError.INVALID_SIGNER_SIGNATURE,
            f"signer.sign() must return {_ED25519_SIGNATURE_LENGTH} bytes; got "
            f"{type(sig).__name__} of length {length_repr}",
        )
    return bytes(sig)


async def _sign_record(record: PoeRecord, signer: Signer) -> PoeRecord:
    """Sign a record path-1 (in-memory Ed25519 / KMS / HSM) and return a new
    record with the COSE_Sign1 entry embedded in ``sigs[]``.
    """
    signer_pubkey = _assert_signer(signer)
    sig_structure_bytes, _protected_header_bytes = prepare_sig_structure(
        record=record,
        signer_pubkey=signer_pubkey,
    )
    signature = await _invoke_signer(signer, sig_structure_bytes)
    _cose_sign1_bytes, sig_entry = assemble_cose_sign1(
        record=record,
        signer_pubkey=signer_pubkey,
        signature=signature,
    )
    return {**record, "sigs": [sig_entry]}


async def _encode_record(record: PoeRecord, signer: Signer | None) -> bytes:
    if signer is None:
        return encode_poe_record(record)
    signed = await _sign_record(record, signer)
    return encode_poe_record(signed)


def _arweave_uri_placeholder() -> str:
    """A worst-case-width stand-in for a not-yet-minted ``ar://<tx>`` URI,
    used in pre-upload record-size estimates."""
    return "ar://" + "A" * _ARWEAVE_TX_ID_CHARS


def _quote_is_fresh(quote: QuoteResponse, *, now: int | None = None) -> bool:
    """Whether the price lock is still comfortably inside its TTL. An
    unparseable ``expires_at`` reads as fresh: the client cannot assess it, a
    re-quote would carry an equally unparseable one, and the gateway stays
    the authority at consume time."""
    expires = _rfc3339_to_epoch_seconds(quote.get("expires_at", ""))
    if expires is None:
        return True
    current = int(time.time()) if now is None else now
    return current + _QUOTE_EXPIRY_SKEW_SECONDS < expires


def _assert_in_usd(quote: QuoteResponse) -> None:
    """Every number read from a quote is held against micro-USD: the caller's
    cap, a price shown before, a charge. A quote in another currency has no
    such number, however its amounts look."""
    currency = quote.get("currency")
    if currency != "USD":
        raise PublishError(
            PublishError.INVALID_QUOTE_AMOUNT,
            f"a quote in {currency!r} is not a price in USD",
        )


def _quoted_usd_micros(quote: QuoteResponse) -> int:
    """The quoted price as an integer. Money stays an integer in-process and a
    decimal string on the wire, so the gateway's ``amount`` string is parsed
    exactly (digits only — no sign, no whitespace, no fraction)."""
    _assert_in_usd(quote)
    amount = quote.get("amount")
    if not isinstance(amount, str) or not (amount.isascii() and amount.isdigit()):
        raise PublishError(
            PublishError.INVALID_QUOTE_AMOUNT,
            f"quote amount {amount!r} is not a decimal micro-USD string",
        )
    return int(amount)


_QUOTE_PARTS = ("storage_usd_micros", "network_usd_micros", "service_usd_micros")


def _quote_parts(quote: QuoteResponse) -> tuple[int, int] | None:
    """The two things a quote is made of for a publish whose files are stored
    first, as ``(storage, publish)``: the storage of the files, charged as
    each file arrives, and what the publish itself charges (network and
    service). ``None`` when the quote does not carry its parts as plain
    decimal integers."""
    _assert_in_usd(quote)
    # The answer is read as it came: only the members asked for are checked.
    breakdown: object = quote.get("breakdown")
    if not isinstance(breakdown, dict):
        return None
    parts: list[int] = []
    for name in _QUOTE_PARTS:
        part = breakdown.get(name)
        if not isinstance(part, str) or not (part.isascii() and part.isdigit()):
            return None
        parts.append(int(part))
    return parts[0], parts[1] + parts[2]


def _named_charges(charges: Sequence[int | None]) -> int:
    """The charges the gateway named, added up."""
    named = 0
    for charge in charges:
        if charge is None:
            continue
        # Anything else would make the price something other than an integer,
        # or lower it.
        if not _is_charge(charge):
            raise ValueError("a charge is a whole, non-negative number of micro-USD")
        named += charge
    return named


def _quote_price(quote: QuoteResponse, charges: Sequence[int | None]) -> int:
    """The price of a quote for files that are all stored: its total, or, when
    that is more, what is already known to be spent with it. That is every
    charge named for a file, plus the parts the publish charges."""
    total = _quoted_usd_micros(quote)
    parts = _quote_parts(quote)
    known = _named_charges(charges) + (0 if parts is None else parts[1])
    return max(known, total)


def _refuse_above(max_usd_micros: int, price: int) -> None:
    if price > max_usd_micros:
        raise MaxUsdExceededError(str(price), max_usd_micros)


@dataclass(frozen=True)
class FileToStore:
    """A file of a publish whose files are stored one after the other."""

    bytes: int
    """The size of the file in bytes."""
    charged_usd_micros: int | None = None
    """What the gateway charged for storing it, once it is stored and the
    answer said so."""


def price_while_storing(*, quote: QuoteResponse, files: Sequence[FileToStore]) -> int:
    """What a publish comes to in total, in micro-USD, while its files are
    being stored. For a caller who stores several files with
    ``upload_resumable`` and publishes them in one record: hold this against
    the price you agreed to before every upload, and
    :func:`price_after_storing` before the publish. The sealed helpers do both
    with their ``max_usd_micros``.

    ``quote`` is a quote for the whole publish, all of its files and its
    record. ``files`` is every file of the publish, stored or not.

    It is what was charged so far, plus a forecast for the other files, plus
    what the publish charges. The forecast for a file is its share, by size, of
    the storage part of the quote. A file stored with no charge named, or with
    a charge of zero, was stored before: its answer does not say what that
    cost, so it counts with its forecast too. A quote that does not name its
    parts is shared out as a whole, and the price is then never less than its
    total.

    Raises :class:`PublishError` (``INVALID_QUOTE_AMOUNT``) for a quote that is
    not in USD or whose total is not a string of decimal digits, and
    ``ValueError`` for a size or a charge that is not a whole, non-negative
    number.
    """
    total = _quoted_usd_micros(quote)
    parts = _quote_parts(quote)
    charged = _named_charges([file.charged_usd_micros for file in files])
    for file in files:
        if isinstance(file.bytes, bool) or not isinstance(file.bytes, int) or file.bytes < 0:
            raise ValueError("the size of a file is a whole, non-negative number of bytes")
    all_bytes = sum(file.bytes for file in files)
    forecast_bytes = sum(file.bytes for file in files if not file.charged_usd_micros)
    storage, publish = parts if parts is not None else (total, 0)
    # Rounded down: a forecast that is a fraction too high would refuse a
    # publish that costs exactly what was agreed to.
    forecast = storage if all_bytes == 0 else storage * forecast_bytes // all_bytes
    price = charged + forecast + publish
    return max(price, total) if parts is None or charged == 0 else price


def _enforce_max_usd_micros(
    max_usd_micros: int | None, *, quote: QuoteResponse, files: Sequence[FileToStore]
) -> None:
    """Refuse to go on when what a publish comes to exceeds the caller's cap."""
    if max_usd_micros is not None:
        _refuse_above(max_usd_micros, price_while_storing(quote=quote, files=files))


def _storage_spent(charges: Sequence[int | None], uploaded_under: QuoteResponse) -> int | None:
    """What storing the files cost. A charge the gateway named for a file
    counts as it is. A file without one, or with a charge of zero, was stored
    before: the answer does not say what that cost, so the storage part of the
    quote the uploads ran under stands in for the whole set unless the named
    charges already exceed it. ``None`` when that part is needed and not
    known."""
    named = _named_charges(charges)
    if all(charge is not None and charge > 0 for charge in charges):
        return named
    parts = _quote_parts(uploaded_under)
    return None if parts is None else max(named, parts[0])


def price_after_storing(
    *,
    uploaded_under: QuoteResponse,
    to_consume: QuoteResponse,
    charges: Sequence[int | None],
) -> int:
    """What a publish costs in total, in micro-USD, once its files are stored.
    For a caller who stores content with ``upload_resumable`` and publishes it
    in a second call: hold this against the price you agreed to before you
    publish. ``publish_merkle`` and the sealed helpers do so with their
    ``max_usd_micros``.

    ``uploaded_under`` is the quote the uploads ran under, ``to_consume`` the
    quote the publish is about to consume (the same one while it is live), and
    ``charges`` what the gateway charged for each stored file
    (``charged_usd_micros`` of the upload result), ``None`` where it did not
    say.

    The total of the quote about to be consumed is not the answer: storage was
    charged when the bytes arrived, at the price of that moment, and the
    publish charges only the network and service parts of its quote. So the
    price is what storage was charged plus those two parts. Where one of them
    is not known, the total of the quote stands in for the sum, and never less
    than what is known.

    Raises :class:`PublishError` (``INVALID_QUOTE_AMOUNT``) for a quote that is
    not in USD, or whose total is needed and is not a string of decimal digits,
    and ``ValueError`` for a charge that is not a whole, non-negative number.
    """
    parts = _quote_parts(to_consume)
    storage = None if parts is None else _storage_spent(charges, uploaded_under)
    if parts is None or storage is None:
        return _quote_price(to_consume, charges)
    return storage + parts[1]


async def _quote_to_publish_with(
    config: ResolvedConfig,
    *,
    uploaded_under: QuoteResponse,
    quote_request: QuoteInput,
    max_usd_micros: int | None,
    charges: Sequence[int | None],
) -> QuoteResponse:
    """The quote to publish with, once the files are stored: the one the
    uploads ran under while its price lock is still live, a new one for the
    same shape when a slow upload outlived it. Either way the publish is held
    to the cap first (:func:`price_after_storing`): the price may have moved
    while an upload ran, and the cap is a promise about what gets spent."""
    to_consume = (
        uploaded_under
        if _quote_is_fresh(uploaded_under)
        else await request_quote(config, quote_request)
    )
    if max_usd_micros is not None:
        _refuse_above(
            max_usd_micros,
            price_after_storing(
                uploaded_under=uploaded_under, to_consume=to_consume, charges=charges
            ),
        )
    return to_consume


def _rfc3339_to_epoch_seconds(text: str) -> int | None:
    """Parse an RFC 3339 timestamp (``YYYY-MM-DDTHH:MM:SS``, optional
    fractional seconds, a ``Z`` or ``±HH:MM`` offset) to POSIX seconds.

    Hand-rolled to pin one cross-SDK behaviour for the freshness gate rather
    than inheriting a host library's leniencies (naive timestamps, exotic
    separators). Returns ``None`` for anything malformed — the freshness
    check treats that as "cannot assess", never as an error.
    """
    raw = text.strip().encode("utf-8")
    if len(raw) < 20:
        return None

    def digits(start: int, end: int) -> int | None:
        chunk = raw[start:end]
        if not chunk.isdigit():
            return None
        return int(chunk)

    def expect(index: int, allowed: bytes) -> bool:
        return raw[index] in allowed

    year = digits(0, 4)
    month = digits(5, 7)
    day = digits(8, 10)
    hour = digits(11, 13)
    minute = digits(14, 16)
    second = digits(17, 19)
    if (
        year is None
        or month is None
        or day is None
        or hour is None
        or minute is None
        or second is None
    ):
        return None
    if not (
        expect(4, b"-")
        and expect(7, b"-")
        and expect(10, b"Tt ")
        and expect(13, b":")
        and expect(16, b":")
    ):
        return None
    if not 1 <= month <= 12 or not 1 <= day <= _days_in_month(year, month):
        return None
    # Second 60 (a leap second) is accepted and clamped by the arithmetic.
    if hour > 23 or minute > 59 or second > 60:
        return None

    # Skip an optional fractional-seconds part (whole-second precision is
    # enough for the skew window).
    i = 19
    if raw[i : i + 1] == b".":
        i += 1
        start = i
        while i < len(raw) and raw[i : i + 1].isdigit():
            i += 1
        if i == start:
            return None

    tail = raw[i:]
    if tail in (b"Z", b"z"):
        offset_seconds = 0
    elif len(tail) == 6 and tail[0:1] in (b"+", b"-") and tail[3:4] == b":":
        offset_hours = digits(i + 1, i + 3)
        offset_minutes = digits(i + 4, i + 6)
        if offset_hours is None or offset_minutes is None:
            return None
        if offset_hours > 23 or offset_minutes > 59:
            return None
        magnitude = offset_hours * 3600 + offset_minutes * 60
        offset_seconds = magnitude if tail[0:1] == b"+" else -magnitude
    else:
        return None

    days = _days_from_civil(year, month, day)
    return days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 for a proleptic-Gregorian civil date (the
    standard days-from-civil algorithm; Python's floor division matches the
    Euclidean division the algorithm assumes for a positive divisor)."""
    y = year - 1 if month <= 2 else year
    era = y // 400
    yoe = y - era * 400  # [0, 399]
    mp = (month + 9) % 12  # March = 0
    doy = (153 * mp + 2) // 5 + day - 1  # [0, 365]
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy  # [0, 146096]
    return era * 146_097 + doe - 719_468


def _days_in_month(year: int, month: int) -> int:
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0
    return 29 if leap else 28


async def publish_content(
    config: ResolvedConfig,
    *,
    content: bytes | str,
    quote_id: str,
    signer: Signer | None = None,
    hash_alg: SupportedHashAlg | None = None,
    hash_algs: Sequence[SupportedHashAlg] = (),
    uris: Sequence[str] | None = None,
    supersedes: str | None = None,
    idempotency_key: str | None = None,
) -> PublishResponse:
    """Hash-only PoE — anchor a single content blob's digest, optionally with
    one path-1 signature. No Arweave, no /uploads.

    ``hash_alg`` plus ``hash_algs`` co-hash the content under the union of the
    named algorithms (first-seen order, deduplicated, defaulting to a single
    ``sha2-256``). ``uris`` are optional ``{ar://, ipfs://}`` retrieval pointers
    for the already-pinned public content; ``supersedes`` links this record to
    the transaction it replaces.
    """
    if signer is not None:
        _assert_signer(signer)
    resolved_uris = _validate_uris(uris)
    supersedes_bytes = _resolve_supersedes(supersedes)
    content_bytes = _to_bytes(content)
    hashes: dict[SupportedHashAlg, bytes] = {
        alg: _hash_content(content_bytes, alg) for alg in resolve_hash_algs(hash_alg, hash_algs)
    }

    item: Item = {"hashes": hashes}
    if resolved_uris is not None:
        item["uris"] = resolved_uris
    record: PoeRecord = {"v": 1, "items": [item]}
    if supersedes_bytes is not None:
        record["supersedes"] = supersedes_bytes
    record_bytes = await _encode_record(record, signer)
    return await submit_record(
        config, record=record_bytes, quote_id=quote_id, idempotency_key=idempotency_key
    )


# Both registered hash algorithms produce 32-byte digests. Kept as a per-alg
# map for forward-compat when wider hash registries land.
_DIGEST_BYTE_LENGTH: dict[SupportedHashAlg, int] = {
    "sha2-256": 32,
    "blake2b-256": 32,
}


async def publish_prehashed(
    config: ResolvedConfig,
    *,
    hashes: dict[SupportedHashAlg, str],
    quote_id: str,
    signer: Signer | None = None,
    uris: Sequence[str] | None = None,
    supersedes: str | None = None,
    idempotency_key: str | None = None,
) -> PublishResponse:
    """Hash-already-computed PoE — anchor a precomputed content digest
    (hex-encoded), optionally signed. ``uris`` are optional
    ``{ar://, ipfs://}`` retrieval pointers; ``supersedes`` links this record
    to the transaction it replaces.
    """
    if signer is not None:
        _assert_signer(signer)
    resolved_uris = _validate_uris(uris)
    supersedes_bytes = _resolve_supersedes(supersedes)
    present = [(alg, hex_digest) for alg, hex_digest in hashes.items() if hex_digest]
    if not present:
        raise PublishError(
            PublishError.INVALID_DIGEST,
            "publish_prehashed requires at least one digest in `hashes`",
        )
    decoded: dict[SupportedHashAlg, bytes] = {}
    for alg, hex_digest in present:
        if alg not in _DIGEST_BYTE_LENGTH:
            raise PublishError(
                PublishError.UNSUPPORTED_HASH_ALG,
                f"unsupported hash algorithm '{alg}' (expected 'sha2-256' or 'blake2b-256')",
            )
        digest_bytes = _hex_to_bytes(hex_digest)
        expected = _DIGEST_BYTE_LENGTH[alg]
        if len(digest_bytes) != expected:
            raise PublishError(
                PublishError.INVALID_DIGEST,
                f"hashes[{alg}] must be a {expected}-byte digest (got {len(digest_bytes)} bytes)",
            )
        decoded[alg] = digest_bytes

    item: Item = {"hashes": decoded}
    if resolved_uris is not None:
        item["uris"] = resolved_uris
    record: PoeRecord = {"v": 1, "items": [item]}
    if supersedes_bytes is not None:
        record["supersedes"] = supersedes_bytes
    record_bytes = await _encode_record(record, signer)
    return await submit_record(
        config, record=record_bytes, quote_id=quote_id, idempotency_key=idempotency_key
    )


def _envelope_to_wire(envelope: _SealedEnvelopeDataclass) -> EncryptionEnvelope:
    """Convert the dataclass-shaped wrap output to the TypedDict the encoder
    expects. Field names are wire-identical; only the runtime container shape
    differs.
    """
    # The TypedDict declares scheme/aead/kem as narrow Literal types matching
    # the dataclass's runtime values; cast pins the narrower type at the
    # boundary so downstream encoders typecheck.
    # Per-slot wire shape is KEM-driven (the dataclass carries epk XOR kem_ct):
    #   - x25519:         { epk: bstr(32), wrap: bstr(48) }
    #   - mlkem768x25519: { kem_ct: bstr(1120), wrap: bstr(48) } — the X-Wing
    #     ciphertext as a single byte string, NO per-slot epk.
    slots: list[dict[str, object]]
    if envelope.kem == "mlkem768x25519":
        slots = [{"kem_ct": s.kem_ct or b"", "wrap": s.wrap} for s in envelope.slots]
    else:
        slots = [{"epk": s.epk, "wrap": s.wrap} for s in envelope.slots]
    return cast(
        "EncryptionEnvelope",
        {
            "scheme": envelope.scheme,
            "aead": envelope.aead,
            "kem": envelope.kem,
            "nonce": envelope.nonce,
            "slots": slots,
            "slots_mac": envelope.slots_mac,
        },
    )


async def publish_merkle(
    config: ResolvedConfig,
    *,
    leaves: list[bytes | str],
    signer: Signer | None = None,
    hash_alg: Literal["sha2-256"] = "sha2-256",
    leaf_alg: str | None = None,
    max_usd_micros: int | None = None,
    supersedes: str | None = None,
    chunk_bytes: int | None = None,
) -> PublishMerkleResponse:
    """Batch publish via a Merkle root — N leaves under one transaction.
    The leaves-list CBOR is uploaded to Arweave; the on-chain record carries
    ``merkle[0] = {alg: 'rfc9162-sha256', root, leaf_count, uris: [ar://<tx>]}``.

    The helper owns the whole priced flow: it quotes internally from the
    exact-width record-size estimate (the ``ar://`` URI exists only after
    the upload, but an Arweave transaction id is fixed-width, so the
    estimate is exact), enforces ``max_usd_micros``, uploads the canonical
    leaves-list (storage is addressed by content, so a retry of the same batch
    never pays for its storage twice), refreshes the price lock when the upload
    outlived it, holds what the storage was charged plus what the publish will
    charge to the same cap, and publishes. The response carries the exact
    published record bytes.

    ``leaf_alg`` is the advisory claim written into the uploaded leaves-list
    naming how the leaves were computed; omitted when the leaves carry no
    such claim. Only ``'sha2-256'`` leaves are supported because
    ``rfc9162-sha256`` is the only registered tree algorithm and its
    underlying hash is SHA-256 (32-byte leaves).
    """
    if signer is not None:
        _assert_signer(signer)
    if hash_alg != "sha2-256":
        raise PublishError(
            PublishError.UNSUPPORTED_HASH_ALG,
            f"publish_merkle only supports 'sha2-256' leaves; got {hash_alg!r}",
        )
    if len(leaves) < 1:
        raise PublishError(
            PublishError.INVALID_LEAVES,
            "publish_merkle requires at least one leaf hash",
        )
    supersedes_bytes = _resolve_supersedes(supersedes)

    leaves_bytes: list[bytes] = []
    for idx, leaf in enumerate(leaves):
        b = (
            _hex_to_bytes(leaf, error_code=PublishError.INVALID_LEAVES)
            if isinstance(leaf, str)
            else bytes(leaf)
        )
        if len(b) != _LEAF_DIGEST_LENGTH:
            raise PublishError(
                PublishError.INVALID_LEAVES,
                f"leaves[{idx}] must be a {_LEAF_DIGEST_LENGTH}-byte sha2-256 digest",
            )
        leaves_bytes.append(b)

    root = merkle_sha2_256_root(leaves_bytes)
    leaves_list_cbor = encode_leaves_list(leaves=leaves_bytes, root=root, leaf_alg=leaf_alg)

    # The record side of the quote is the exact-width upper-bound estimate
    # with the fixed-width URI placeholder; the storage side is the exact
    # leaves-list byte count.
    shape = RecordShape(
        items=(),
        signed=signer is not None,
        supersedes=supersedes_bytes is not None,
        merkle=MerkleShape(alg="rfc9162-sha256", uris=(_arweave_uri_placeholder(),)),
    )
    quote_request = QuoteInput(
        record_bytes=estimate_record_bytes(shape),
        recipient_count=0,
        file_sizes=(len(leaves_list_cbor),),
    )
    quote = await request_quote(config, quote_request)
    _enforce_max_usd_micros(max_usd_micros, quote=quote, files=[FileToStore(len(leaves_list_cbor))])

    # A leaves-list at or below the resumable threshold goes out in one
    # request; a larger one is uploaded as a chunked session. No
    # ``Idempotency-Key`` is sent: storage is addressed by the content's hash,
    # so the same bytes are stored and charged once however often they are
    # sent.
    stored = await upload_resumable(config, source=leaves_list_cbor, chunk_bytes=chunk_bytes)
    uri = stored["uri"]

    # A large upload can outlive the price lock; publish only against a live
    # one, and only when storage plus the publish stay under the cap.
    quote = await _quote_to_publish_with(
        config,
        uploaded_under=quote,
        quote_request=quote_request,
        max_usd_micros=max_usd_micros,
        charges=[stored.get("charged_usd_micros")],
    )

    # `rfc9162-sha256` is the only registered tree algorithm string.
    merkle_entry: MerkleCommit = {
        "alg": "rfc9162-sha256",
        "root": root,
        "leaf_count": len(leaves_bytes),
        "uris": [uri],
    }
    record: PoeRecord = {"v": 1, "merkle": [merkle_entry]}
    if supersedes_bytes is not None:
        record["supersedes"] = supersedes_bytes
    record_bytes = await _encode_record(record, signer)
    published = await submit_record(config, record=record_bytes, quote_id=quote["quote_id"])

    return {
        "id": published["id"],
        "tx_hash": published["tx_hash"],
        "status": published["status"],
        "root": root.hex(),
        "leaf_count": len(leaves_bytes),
        "ar_uri": uri,
        "record_bytes": record_bytes,
        "balance_after_usd_micros": published["balance_after_usd_micros"],
    }


__all__ = [
    "FileToStore",
    "MaxUsdExceededError",
    "PublishContentInput",
    "PublishError",
    "PublishMerkleInput",
    "PublishMerkleResponse",
    "PublishPrehashedInput",
    "PublishResponse",
    "Signer",
    "SignerCallback",
    "SupportedHashAlg",
    "SupportedKem",
    "price_after_storing",
    "price_while_storing",
    "publish_content",
    "publish_merkle",
    "publish_prehashed",
]
