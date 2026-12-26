"""The passphrase path of ``enc.scheme 1``.

No slots, no ``slots_mac``: the content key is derived directly from the
passphrase (Argon2id over the normalized passphrase), and the key commitment
is carried off-chain as a 32-byte header at the start of the ciphertext blob,
so a chain-only observer gets no offline passphrase-test oracle. Wrong
passphrase, altered KDF parameters, and altered ciphertext are indistinguishable
by design (all ``TAMPERED_CIPHERTEXT``).
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall._crypto.kdf import argon2id_v13
from cardanowall._crypto.passphrase import PassphraseNormalizationError, normalize_passphrase
from cardanowall._crypto.stream import TAG_SIZE, StreamTamperedError, stream_open, stream_seal

from .content_hashes import content_matches_hashes
from .envelope import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    CEK_LENGTH,
    NONCE_LENGTH,
    PASSPHRASE_KDF_ARGON2ID,
    Argon2idParams,
    PassphraseEnvelope,
    PassphraseSealedPoeOutput,
)
from .errors import (
    UNWRAP_REASON_CONTENT_HASH_MISMATCH,
    UNWRAP_REASON_TAMPERED_CIPHERTEXT,
    EciesSealedPoeError,
    SealedStreamError,
)
from .stream_body import SealedPoeStream, SourceElement, open_body, seal_body, split_head
from .transcript import (
    COMMITMENT_LENGTH,
    compute_pw_hash,
    item_hashes_hash,
    passphrase_commitment,
    passphrase_payload_key,
)
from .unwrap import UnwrapResult

# The smallest well-formed blob: the commitment header and the lone tag of the
# empty plaintext.
MIN_PASSPHRASE_BLOB_LENGTH: Final[int] = COMMITMENT_LENGTH + TAG_SIZE
PASSPHRASE_SALT_MIN_BYTES: Final[int] = 16
PASSPHRASE_SALT_MAX_BYTES: Final[int] = 64
# The registry floors: a record below them is outside the construction.
PASSPHRASE_ARGON2_M_MIN: Final[int] = 65536
PASSPHRASE_ARGON2_T_MIN: Final[int] = 3
PASSPHRASE_ARGON2_P_MIN: Final[int] = 1
_PARAM_VALUE_MAX: Final[int] = 0xFFFF_FFFF

# The reference ceiling on Argon2id parameters: what a seal may ask of every
# reader, and what an open spends at most on a record it has not authenticated
# yet. The structural validator applies the same constant, so a record sealed
# here is never refused there. An open may raise or lower it (``limits``); a
# seal may not, since everybody else would refuse the record.
PASSPHRASE_ARGON2_CEILING: Final[Argon2idParams] = Argon2idParams(m=2_097_152, t=16, p=8)

# The registry floor profile with the recommended parallelism.
_DEFAULT_PARAMS: Final[Argon2idParams] = Argon2idParams(m=65536, t=3, p=4)


@dataclass(frozen=True)
class PassphraseOpenLimits:
    """The most an open will spend on Argon2id for one record. A field left
    ``None`` keeps the value of ``PASSPHRASE_ARGON2_CEILING``."""

    max_memory_kib: int | None = None
    max_iterations: int | None = None
    max_parallelism: int | None = None


@dataclass(frozen=True)
class FixedPassphraseSecrets:
    """The salt and nonce a test vector fixes in place of fresh randomness."""

    salt: bytes
    nonce: bytes


# The stage of `open_with_passphrase_cek` that failed.
CEK_OPEN_FAILED_KEY_COMMITMENT: Final[str] = "key_commitment"
CEK_OPEN_FAILED_BLOB: Final[str] = "blob"


@dataclass(frozen=True, repr=False)
class PassphraseCekOpenResult:
    """What opening one copy of a blob under an already derived key gave.

    ``matched`` true carries the ``plaintext``. Otherwise ``reason`` is
    ``TAMPERED_CIPHERTEXT`` with ``failed`` naming the stage (``key_commitment``:
    the key does not reproduce the blob's header, so another copy of the blob
    will not help; ``blob``: the header matched and the body is cut, altered or
    extended, so another copy may open), or ``CONTENT_HASH_MISMATCH`` with
    ``failed`` unset.
    """

    matched: bool
    plaintext: bytes | None
    reason: str | None
    failed: str | None

    def __repr__(self) -> str:
        plaintext = (
            f"<redacted; {len(self.plaintext)} byte(s)>" if self.plaintext is not None else "None"
        )
        return (
            f"PassphraseCekOpenResult(matched={self.matched!r}, plaintext={plaintext}, "
            f"reason={self.reason!r}, failed={self.failed!r})"
        )


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _assert_uint32(value: int, name: str) -> None:
    if not _is_int(value) or value < 0 or value > _PARAM_VALUE_MAX:
        raise EciesSealedPoeError(
            EciesSealedPoeError.INVALID_PASSPHRASE_PARAMS,
            f"passphrase.params.{name} MUST be a uint in 0..2^32-1, got {value!r}",
        )


# Shape checks shared by seal (over caller inputs) and open (over wire data),
# run before any KDF work, in a pinned order: the nonce, the salt bounds, each
# parameter a uint within the wire range, then the registry floors. A
# below-floor passphrase envelope is categorically outside the construction: it
# cannot be produced OR opened through this API, so weak-KDF records never
# enter circulation.
def _assert_passphrase_block(nonce: bytes, salt: bytes, params: Argon2idParams) -> None:
    if len(nonce) != NONCE_LENGTH:
        raise EciesSealedPoeError(
            EciesSealedPoeError.NONCE_LENGTH_MISMATCH,
            f"nonce MUST be exactly {NONCE_LENGTH} bytes, got {len(nonce)}",
        )
    if len(salt) < PASSPHRASE_SALT_MIN_BYTES:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_PASSPHRASE_SALT_TOO_SHORT,
            f"passphrase.salt MUST be at least {PASSPHRASE_SALT_MIN_BYTES} bytes, got {len(salt)}",
        )
    if len(salt) > PASSPHRASE_SALT_MAX_BYTES:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_PASSPHRASE_SALT_TOO_LONG,
            f"passphrase.salt MUST be at most {PASSPHRASE_SALT_MAX_BYTES} bytes, got {len(salt)}",
        )
    _assert_uint32(params.m, "m")
    _assert_uint32(params.t, "t")
    _assert_uint32(params.p, "p")
    if (
        params.m < PASSPHRASE_ARGON2_M_MIN
        or params.t < PASSPHRASE_ARGON2_T_MIN
        or params.p < PASSPHRASE_ARGON2_P_MIN
    ):
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW,
            f"passphrase.params MUST satisfy m >= {PASSPHRASE_ARGON2_M_MIN}, "
            f"t >= {PASSPHRASE_ARGON2_T_MIN}, p >= {PASSPHRASE_ARGON2_P_MIN}; "
            f"got m={params.m}, t={params.t}, p={params.p}",
        )


def _resolve_ceiling(limits: PassphraseOpenLimits | None) -> Argon2idParams:
    limits = limits if limits is not None else PassphraseOpenLimits()
    ceiling = Argon2idParams(
        m=limits.max_memory_kib
        if limits.max_memory_kib is not None
        else PASSPHRASE_ARGON2_CEILING.m,
        t=limits.max_iterations
        if limits.max_iterations is not None
        else PASSPHRASE_ARGON2_CEILING.t,
        p=limits.max_parallelism
        if limits.max_parallelism is not None
        else PASSPHRASE_ARGON2_CEILING.p,
    )
    for value in (ceiling.m, ceiling.t, ceiling.p):
        if not _is_int(value) or value < 1 or value > _PARAM_VALUE_MAX:
            raise EciesSealedPoeError(
                EciesSealedPoeError.INVALID_PASSPHRASE_PARAMS,
                f"each passphrase limit MUST be an integer in 1..2^32-1, got {value!r}",
            )
    return ceiling


# Refused before Argon2id allocates anything: the parameters of a record are
# read before the record is authenticated, so they are the sender's to choose.
def _assert_within_ceiling(params: Argon2idParams, ceiling: Argon2idParams) -> None:
    if params.m > ceiling.m or params.t > ceiling.t or params.p > ceiling.p:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_PASSPHRASE_PARAMS_EXCEED_POLICY,
            f"passphrase.params m={params.m}, t={params.t}, p={params.p} exceed the accepted "
            f"ceiling m={ceiling.m}, t={ceiling.t}, p={ceiling.p}",
        )


# Envelope checks shared by every open, in a pinned order (scheme, aead, alg,
# then the passphrase block), so each surface rejects a malformed envelope with
# the identical typed error.
def _assert_openable_envelope(envelope: PassphraseEnvelope) -> None:
    if envelope.scheme != 1:
        raise EciesSealedPoeError(
            EciesSealedPoeError.UNSUPPORTED_ENVELOPE_SCHEME,
            f"envelope.scheme={envelope.scheme} unsupported (expected 1)",
        )
    if envelope.aead != AEAD_CHACHA20_POLY1305_STREAM64K:
        raise EciesSealedPoeError(
            EciesSealedPoeError.UNSUPPORTED_AEAD_ALG,
            f"envelope.aead={envelope.aead!r} unsupported "
            f"(expected {AEAD_CHACHA20_POLY1305_STREAM64K!r})",
        )
    if envelope.alg != PASSPHRASE_KDF_ARGON2ID:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_PASSPHRASE_ALG_UNSUPPORTED,
            f"passphrase.alg={envelope.alg!r} unsupported (expected {PASSPHRASE_KDF_ARGON2ID!r})",
        )
    _assert_passphrase_block(envelope.nonce, envelope.salt, envelope.params)


# Normalize a caller passphrase under cardano-poe-pw-norm-v1, mapping the
# normalizer's typed failures onto the construction error type.
def _normalize(passphrase: str) -> bytes:
    try:
        return normalize_passphrase(passphrase)
    except PassphraseNormalizationError as cause:
        raise EciesSealedPoeError(cause.code, str(cause)) from cause


# CEK = argon2id(password, salt, params, 32) with the Argon2 version pinned at
# 0x13; `password` is the already-normalized passphrase byte string.
def _argon2id_cek(password: bytes, salt: bytes, params: Argon2idParams) -> bytes:
    try:
        return argon2id_v13(password, salt, params.m, params.t, params.p, CEK_LENGTH)
    except Exception as cause:
        raise EciesSealedPoeError(
            EciesSealedPoeError.KDF_DERIVATION_FAILED,
            f"argon2id derivation failed: {cause}",
        ) from cause


def _commitment_for(envelope: PassphraseEnvelope, cek: bytes, hashes_hash: bytes) -> bytes:
    return passphrase_commitment(
        cek, compute_pw_hash(envelope.nonce, envelope.salt, envelope.params, hashes_hash)
    )


@dataclass(frozen=True)
class _SealPlan:
    """A passphrase seal whose inputs have all been judged; no key derived yet."""

    envelope: PassphraseEnvelope
    password: bytes
    hashes_hash: bytes


# Typed rejections fire in a pinned order, all before the key derivation: the
# hash claim, passphrase normalization, the passphrase block (nonce, salt,
# parameter range, floors), then the ceiling.
def _plan_seal(
    hashes: Mapping[str, bytes],
    passphrase: str,
    params: Argon2idParams | None,
    fixed: FixedPassphraseSecrets | None,
) -> _SealPlan:
    hashes_hash = item_hashes_hash(hashes)
    password = _normalize(passphrase)
    params = params if params is not None else _DEFAULT_PARAMS
    # The salt is the sole cross-record separator for a reused passphrase, so it
    # is drawn fresh for every envelope.
    salt = fixed.salt if fixed is not None else secrets.token_bytes(PASSPHRASE_SALT_MIN_BYTES)
    nonce = fixed.nonce if fixed is not None else secrets.token_bytes(NONCE_LENGTH)
    _assert_passphrase_block(nonce, salt, params)
    _assert_within_ceiling(params, PASSPHRASE_ARGON2_CEILING)
    return _SealPlan(
        envelope=PassphraseEnvelope(
            scheme=1,
            aead=AEAD_CHACHA20_POLY1305_STREAM64K,
            nonce=nonce,
            alg=PASSPHRASE_KDF_ARGON2ID,
            salt=salt,
            params=Argon2idParams(m=params.m, t=params.t, p=params.p),
        ),
        password=password,
        hashes_hash=hashes_hash,
    )


def _key_seal(plan: _SealPlan) -> tuple[bytes, bytes]:
    """``(commitment, payload_key)`` of a planned seal: the one Argon2id run."""
    envelope = plan.envelope
    cek = _argon2id_cek(plan.password, envelope.salt, envelope.params)
    return (
        _commitment_for(envelope, cek, plan.hashes_hash),
        passphrase_payload_key(cek, envelope.nonce),
    )


def passphrase_seal_buffered(
    *,
    plaintext: bytes,
    passphrase: str,
    hashes: Mapping[str, bytes],
    params: Argon2idParams | None = None,
    fixed: FixedPassphraseSecrets | None = None,
) -> PassphraseSealedPoeOutput:
    """The buffered seal behind :func:`passphrase_sealed_poe_seal` and its
    vector twin."""
    plan = _plan_seal(hashes, passphrase, params, fixed)
    # Refused before the key derivation: nothing is spent on, or encrypted for,
    # a record whose claim about its content is false.
    if not content_matches_hashes(hashes, plaintext):
        raise EciesSealedPoeError(
            EciesSealedPoeError.CONTENT_HASH_MISMATCH,
            "plaintext does not match the digests in hashes",
        )
    commitment, payload_key = _key_seal(plan)
    return PassphraseSealedPoeOutput(
        envelope=plan.envelope, ciphertext=commitment + stream_seal(payload_key, plaintext)
    )


def passphrase_sealed_poe_seal(
    *,
    plaintext: bytes,
    passphrase: str,
    hashes: Mapping[str, bytes],
    params: Argon2idParams | None = None,
) -> PassphraseSealedPoeOutput:
    """Seal ``plaintext`` under a passphrase. The 16-byte salt and the nonce are
    drawn fresh on every call.

    ``hashes`` is the item's complete hashes map; its labelled digest is bound
    into the passphrase transcript, and the plaintext must be the one these
    digests name. ``params`` are the Argon2id work factors; the default is the
    registry floor with the recommended parallelism (m = 65536 KiB, t = 3,
    p = 4). They may not exceed ``PASSPHRASE_ARGON2_CEILING``: every reader
    would refuse such a record.

    Raises :class:`EciesSealedPoeError`, in this order and before the key
    derivation: the hash claim, passphrase normalization, the parameter range
    (``INVALID_PASSPHRASE_PARAMS``), the floors
    (``ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW``), the ceiling
    (``ENC_PASSPHRASE_PARAMS_EXCEED_POLICY``), then the content against
    ``hashes`` (``CONTENT_HASH_MISMATCH``).
    """
    return passphrase_seal_buffered(
        plaintext=plaintext, passphrase=passphrase, hashes=hashes, params=params
    )


def _open_blob_under_cek(
    envelope: PassphraseEnvelope,
    cek: bytes,
    blob: bytes,
    hashes: Mapping[str, bytes],
    hashes_hash: bytes,
) -> PassphraseCekOpenResult:
    def failed(reason: str, stage: str | None) -> PassphraseCekOpenResult:
        return PassphraseCekOpenResult(matched=False, plaintext=None, reason=reason, failed=stage)

    if len(blob) < MIN_PASSPHRASE_BLOB_LENGTH:
        return failed(UNWRAP_REASON_TAMPERED_CIPHERTEXT, CEK_OPEN_FAILED_BLOB)
    # The commitment is verified in constant time BEFORE any decryption: a wrong
    # passphrase, an altered parameter (salt, m, t, p, nonce), a spliced `hashes`
    # map, and a changed header all make it fail.
    if not compare_ct(_commitment_for(envelope, cek, hashes_hash), blob[:COMMITMENT_LENGTH]):
        return failed(UNWRAP_REASON_TAMPERED_CIPHERTEXT, CEK_OPEN_FAILED_KEY_COMMITMENT)
    try:
        plaintext = stream_open(
            passphrase_payload_key(cek, envelope.nonce), blob[COMMITMENT_LENGTH:]
        )
    except StreamTamperedError:
        return failed(UNWRAP_REASON_TAMPERED_CIPHERTEXT, CEK_OPEN_FAILED_BLOB)
    if not content_matches_hashes(hashes, plaintext):
        return failed(UNWRAP_REASON_CONTENT_HASH_MISMATCH, None)
    return PassphraseCekOpenResult(matched=True, plaintext=plaintext, reason=None, failed=None)


def derive_passphrase_cek(
    *,
    envelope: PassphraseEnvelope,
    passphrase: str,
    limits: PassphraseOpenLimits | None = None,
) -> bytes:
    """Derive the content-encryption key of a passphrase-path envelope.

    Argon2id is the expensive step of opening, and the key depends only on the
    passphrase and the envelope, never on the ciphertext blob. A caller that
    tries several copies of a blob derives the key once and opens each copy
    with :func:`open_with_passphrase_cek`.

    Typed rejections fire in a pinned order: the limits, passphrase
    normalization, the envelope identifiers and shape, the ceiling on the
    parameters, then the derivation itself.
    """
    ceiling = _resolve_ceiling(limits)
    password = _normalize(passphrase)
    _assert_openable_envelope(envelope)
    _assert_within_ceiling(envelope.params, ceiling)
    return _argon2id_cek(password, envelope.salt, envelope.params)


def open_with_passphrase_cek(
    *,
    envelope: PassphraseEnvelope,
    cek: bytes,
    ciphertext: bytes,
    hashes: Mapping[str, bytes],
) -> PassphraseCekOpenResult:
    """Open a passphrase-path blob with a key from
    :func:`derive_passphrase_cek`. Runs no key derivation. The result names the
    stage that failed, see :class:`PassphraseCekOpenResult`."""
    hashes_hash = item_hashes_hash(hashes)
    _assert_openable_envelope(envelope)
    if len(cek) != CEK_LENGTH:
        raise EciesSealedPoeError(
            EciesSealedPoeError.INVALID_CEK_LENGTH,
            f"cek MUST be exactly {CEK_LENGTH} bytes, got {len(cek)}",
        )
    return _open_blob_under_cek(envelope, cek, ciphertext, hashes, hashes_hash)


# Every check an open makes before anything is read from the blob, in the
# pinned order: the limits, the hash claim, passphrase normalization, the
# envelope, then the ceiling. Returns (hashes_hash, password).
def _prepare_open(
    envelope: PassphraseEnvelope,
    passphrase: str,
    hashes: Mapping[str, bytes],
    limits: PassphraseOpenLimits | None,
) -> tuple[bytes, bytes]:
    ceiling = _resolve_ceiling(limits)
    hashes_hash = item_hashes_hash(hashes)
    password = _normalize(passphrase)
    _assert_openable_envelope(envelope)
    _assert_within_ceiling(envelope.params, ceiling)
    return hashes_hash, password


def passphrase_sealed_poe_open(
    *,
    envelope: PassphraseEnvelope,
    ciphertext: bytes,
    passphrase: str,
    hashes: Mapping[str, bytes],
    limits: PassphraseOpenLimits | None = None,
) -> UnwrapResult:
    """Open a passphrase-path blob.

    Returns a result whose ``matched`` is true with the ``plaintext``, or false
    with a ``reason`` and no plaintext: ``TAMPERED_CIPHERTEXT`` (a wrong
    passphrase, an altered parameter or header, a blob that is cut, altered or
    extended: indistinguishable by design) or ``CONTENT_HASH_MISMATCH``
    (everything authenticated, and the plaintext is not the one ``hashes``
    names).

    ``limits`` raises or lowers the most this open spends on Argon2id; without
    it the ceiling is ``PASSPHRASE_ARGON2_CEILING``.

    Raises :class:`EciesSealedPoeError`, in this order and before any key
    derivation: the limits (each an integer in 1..2^32-1, else
    ``INVALID_PASSPHRASE_PARAMS``), the hash claim, passphrase normalization,
    the envelope (scheme, aead, alg, nonce, salt, parameter range, floors),
    then the ceiling (``ENC_PASSPHRASE_PARAMS_EXCEED_POLICY``). A blob shorter
    than 48 bytes is ``TAMPERED_CIPHERTEXT`` without Argon2id being run.
    """
    hashes_hash, password = _prepare_open(envelope, passphrase, hashes, limits)
    # A blob shorter than the commitment header plus one tag cannot be
    # well-formed; refusing it before the KDF spends no Argon2 work on it (the
    # blob is public input, so the early return reveals nothing).
    if len(ciphertext) < MIN_PASSPHRASE_BLOB_LENGTH:
        return UnwrapResult(matched=False, plaintext=None, reason=UNWRAP_REASON_TAMPERED_CIPHERTEXT)
    cek = _argon2id_cek(password, envelope.salt, envelope.params)
    opened = _open_blob_under_cek(envelope, cek, ciphertext, hashes, hashes_hash)
    return UnwrapResult(matched=opened.matched, plaintext=opened.plaintext, reason=opened.reason)


def passphrase_seal_stream_with(
    *,
    plaintext: Iterable[bytes],
    passphrase: str,
    hashes: Mapping[str, bytes],
    params: Argon2idParams | None = None,
    fixed: FixedPassphraseSecrets | None = None,
) -> tuple[PassphraseEnvelope, SealedPoeStream]:
    """The streaming seal behind :func:`passphrase_sealed_poe_seal_stream` and
    its vector twin."""
    plan = _plan_seal(hashes, passphrase, params, fixed)
    commitment, payload_key = _key_seal(plan)

    def body(source: Iterator[bytes]) -> Iterator[bytes]:
        yield commitment
        yield from seal_body(payload_key, source, hashes)

    return plan.envelope, SealedPoeStream(plaintext, body)


def passphrase_sealed_poe_seal_stream(
    *,
    plaintext: Iterable[bytes],
    passphrase: str,
    hashes: Mapping[str, bytes],
    params: Argon2idParams | None = None,
) -> tuple[PassphraseEnvelope, SealedPoeStream]:
    """Seal a plaintext stream under a passphrase.

    Returns ``(envelope, ciphertext)``. The envelope and the 32-byte commitment
    header depend only on the passphrase, the KDF inputs, the nonce and the
    item's ``hashes``, never on the plaintext, so they are resolved up front;
    the ``ciphertext`` stream then yields the commitment first and seals the
    body as it is consumed, one CHUNK_SIZE block at a time.

    Typed input errors are raised by this call, in the buffered seal's order,
    and so is a failed key derivation. A plaintext that does not match
    ``hashes`` fails the ``ciphertext`` iteration with
    ``EciesSealedPoeError(CONTENT_HASH_MISMATCH)`` in place of its last chunk,
    so the blob is publishable only once the stream has been consumed to its
    end without an error. ``ciphertext.close()`` closes ``plaintext``, whether
    or not a chunk was ever asked for.
    """
    return passphrase_seal_stream_with(
        plaintext=plaintext, passphrase=passphrase, hashes=hashes, params=params
    )


def passphrase_sealed_poe_open_stream(
    *,
    envelope: PassphraseEnvelope,
    ciphertext: Iterable[bytes],
    passphrase: str,
    hashes: Mapping[str, bytes],
    limits: PassphraseOpenLimits | None = None,
) -> SealedPoeStream:
    """Open a passphrase-path blob while streaming its body; returns the
    plaintext stream.

    There is no separate outcome to check: the iteration either reaches its
    end, which confirms the whole item, or raises. Every chunk is TENTATIVE
    until then: write the chunks to a private temporary file and rename it into
    place only after the iteration finished without an error, and delete it
    otherwise.

    A mistake in the call or in the envelope raises its typed
    :class:`EciesSealedPoeError` from this call, in the buffered open's order,
    before anything is read from the blob. Everything that depends on the
    passphrase or on the blob is raised by the iteration as a
    :class:`SealedStreamError`:

    * The blob's first 48 bytes (the commitment header plus the lone tag of the
      smallest well-formed STREAM) are read before any key derivation. A source
      that ends below that floor is ``TAMPERED_CIPHERTEXT``, and Argon2id never
      runs for it.
    * The key is derived and the commitment verified in constant time BEFORE
      any chunk is opened. A wrong passphrase and a changed header are both
      ``TAMPERED_CIPHERTEXT``, with nothing handed out.
    * The body then ends as every stream does: ``TAMPERED_CIPHERTEXT`` for a
      body that is altered, cut or extended, ``CONTENT_HASH_MISMATCH`` when the
      plaintext is not the one ``hashes`` names.

    An error of the ``ciphertext`` source itself passes through as it is.
    ``close()`` on the stream, like every one of these endings, closes
    ``ciphertext``, whether or not a chunk was ever asked for.
    """
    hashes_hash, password = _prepare_open(envelope, passphrase, hashes, limits)

    def body(source: Iterator[bytes]) -> Iterator[bytes]:
        # The commitment header and the lone tag of the smallest body are the
        # only bytes copied out of the blob ahead of its chunks.
        head, following = split_head(source, MIN_PASSPHRASE_BLOB_LENGTH)
        if len(head) < MIN_PASSPHRASE_BLOB_LENGTH:
            raise SealedStreamError(
                UNWRAP_REASON_TAMPERED_CIPHERTEXT,
                "the blob is shorter than its commitment header and one tag",
            )

        cek = _argon2id_cek(password, envelope.salt, envelope.params)
        expected = _commitment_for(envelope, cek, hashes_hash)
        if not compare_ct(expected, head[:COMMITMENT_LENGTH]):
            raise SealedStreamError(
                UNWRAP_REASON_TAMPERED_CIPHERTEXT,
                "the key does not reproduce the commitment header of the blob",
            )

        def sealed_chunks() -> Iterator[SourceElement]:
            yield head[COMMITMENT_LENGTH:]
            yield from following

        yield from open_body(passphrase_payload_key(cek, envelope.nonce), sealed_chunks(), hashes)

    return SealedPoeStream(ciphertext, body)
