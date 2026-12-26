"""Sealing to recipient keys: the slots path of ``enc.scheme 1``.

The content key, the nonce and the per-recipient KEM randomness are drawn
fresh on every call, and the public functions offer no way to supply them: a
content key and nonce used for two files reveal both of them. A test vector
fixes them through ``cardanowall.testing``, which is the only caller that
passes ``FixedSealSecrets``.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from cardanowall._crypto.aead import chacha20_poly1305_encrypt
from cardanowall._crypto.kdf import hkdf_sha256
from cardanowall._crypto.kem import x25519_ecdh, x25519_public_key
from cardanowall._crypto.mlkem768x25519 import (
    is_low_order_x25519_public_key,
    mlkem768x25519_public_key_is_valid,
    xwing_encapsulate,
)
from cardanowall._crypto.stream import stream_seal

from .content_hashes import content_matches_hashes
from .envelope import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    CEK_LENGTH,
    KEM_MLKEM768X25519,
    KEM_X25519,
    MAX_DECODED_ENVELOPE_BYTES,
    MAX_SLOTS,
    MLKEM768X25519_ENC_LENGTH,
    MLKEM768X25519_ESEED_LENGTH,
    MLKEM768X25519_PUBLIC_KEY_LENGTH,
    NONCE_LENGTH,
    RECIPIENT_SECRET_KEY_LENGTH,
    WRAP_LENGTH,
    X25519_PUBLIC_KEY_LENGTH,
    SealedEnvelope,
    SealedPoeOutput,
    SealedSlot,
    empty_envelope_of,
    kem_material,
    kem_material_field,
    sealed_envelope_encoded_length,
)
from .errors import EciesSealedPoeError
from .transcript import (
    CARDANO_POE_HKDF_INFO_KEK,
    CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
    compute_slots_hash,
    item_hashes_hash,
    slots_mac_from_hash,
    slots_payload_key,
    x25519_kek_salt,
    xwing_kek_salt,
)

ZERO_NONCE_12: Final[bytes] = b"\x00" * 12


@dataclass(frozen=True)
class FixedSealSecrets:
    """The secrets a test vector fixes in place of fresh randomness.

    ``ephemeral_secrets`` holds one per recipient, in recipient order: a 32-byte
    X25519 ephemeral scalar under ``x25519``, 64 bytes of X-Wing encapsulation
    randomness under ``mlkem768x25519``. ``xwing_encapsulate`` maps a recipient
    key and those 64 bytes to ``(kem_ct, shared_secret)``; the library this
    package runs on encapsulates with its own randomness only, so the one
    caller that fixes it brings the function.
    """

    cek: bytes
    nonce: bytes
    ephemeral_secrets: Sequence[bytes]
    xwing_encapsulate: Callable[[bytes, bytes], tuple[bytes, bytes]]


# Anonymity invariant: wire ordering MUST NOT encode "primary recipient
# first". CSPRNG-seeded Fisher-Yates uniformly permutes the slot array so
# trial-decrypt order leaks no recipient identity. The slot-set HMAC is
# computed AFTER this shuffle, binding the on-wire order.
def _csprng_shuffle(items: list[SealedSlot]) -> list[SealedSlot]:
    rng = secrets.SystemRandom()
    out = list(items)
    for i in range(len(out) - 1, 0, -1):
        j = rng.randrange(i + 1)
        out[i], out[j] = out[j], out[i]
    return out


# Per-slot KEK-uniqueness gate. The zero-nonce wrap is sound only when every
# slot's KEK is unique; the KEK is a deterministic function of the slot's KEM
# material (plus the recipient public key and the envelope nonce), so two slots
# carrying identical KEM material against the same recipient repeat the
# (KEK, nonce) pair. An envelope with duplicate per-slot KEM material is
# rejected on both the producer side (before committing to the wire) and the
# reader side (before any decapsulation).
def assert_unique_slot_kem_material(slots: Sequence[SealedSlot], kem: str) -> None:
    seen: set[bytes] = set()
    for i, slot in enumerate(slots):
        material = kem_material(slot, kem)
        if material in seen:
            raise EciesSealedPoeError(
                EciesSealedPoeError.ENC_SLOTS_DUPLICATE_KEM_MATERIAL,
                f"slots[{i}].{kem_material_field(kem)} duplicates an earlier slot; per-slot KEK "
                "uniqueness is violated",
            )
        seen.add(material)


def _wrap(kek: bytes, info: bytes, cek: bytes) -> bytes:
    # Per-slot wrap AAD MUST be the ASCII literal of the slot's KEK info string
    # (never empty AAD).
    wrap = chacha20_poly1305_encrypt(kek, ZERO_NONCE_12, info, cek)
    if len(wrap) != WRAP_LENGTH:
        raise RuntimeError(f"internal: wrap length={len(wrap)}, expected {WRAP_LENGTH}")
    return wrap


# Wrap the CEK for one classical recipient.
def wrap_slot_x25519(nonce: bytes, pub_r: bytes, priv_eph: bytes | None, cek: bytes) -> SealedSlot:
    eph = priv_eph if priv_eph is not None else secrets.token_bytes(RECIPIENT_SECRET_KEY_LENGTH)
    epk = x25519_public_key(eph)
    kek = hkdf_sha256(
        ikm=x25519_ecdh(eph, pub_r),
        salt=x25519_kek_salt(nonce, epk, pub_r),
        info=CARDANO_POE_HKDF_INFO_KEK,
        length=32,
    )
    return SealedSlot(epk=epk, wrap=_wrap(kek, CARDANO_POE_HKDF_INFO_KEK, cek))


# Wrap the CEK for one hybrid recipient: X-Wing encapsulation, HKDF, AEAD. The
# KEK info label doubles as the wrap AEAD AAD, mirroring the classical path.
def _wrap_slot_mlkem768x25519(
    nonce: bytes, pub_r: bytes, encapsulate: Callable[[bytes], tuple[bytes, bytes]], cek: bytes
) -> SealedSlot:
    enc, shared = encapsulate(pub_r)
    if len(enc) != MLKEM768X25519_ENC_LENGTH:
        raise RuntimeError(f"internal: enc length={len(enc)}, expected {MLKEM768X25519_ENC_LENGTH}")
    kek = hkdf_sha256(
        ikm=shared,
        salt=xwing_kek_salt(nonce, enc, pub_r),
        info=CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
        length=32,
    )
    return SealedSlot(kem_ct=enc, wrap=_wrap(kek, CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519, cek))


_EPHEMERAL_SECRET_LENGTH: Final[dict[str, int]] = {
    KEM_X25519: RECIPIENT_SECRET_KEY_LENGTH,
    KEM_MLKEM768X25519: MLKEM768X25519_ESEED_LENGTH,
}


def _assert_seal_inputs(
    kem: str, recipient_public_keys: Sequence[bytes], fixed: FixedSealSecrets | None
) -> None:
    if kem not in (KEM_X25519, KEM_MLKEM768X25519):
        raise EciesSealedPoeError(
            EciesSealedPoeError.UNSUPPORTED_KEM_ALG,
            f"kem={kem!r} unsupported (expected 'x25519' or 'mlkem768x25519')",
        )
    n = len(recipient_public_keys)
    if n < 1:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_SLOTS_EMPTY,
            f"recipient_public_keys length={n} must be >= 1",
        )
    # The bounds every reader applies to the envelope, in the reader's order. An
    # envelope above one of them is refused by the record encoder and by every
    # recipient, so nothing is sealed, and no storage paid, for a record nobody
    # could use. A transaction carries far less: whoever assembles the record
    # still polices its own byte budget.
    if n > MAX_SLOTS:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_SLOTS_TOO_MANY,
            f"recipient_public_keys length={n} exceeds MAX_SLOTS={MAX_SLOTS}",
        )
    envelope_bytes = sealed_envelope_encoded_length(empty_envelope_of(kem, n))
    if envelope_bytes > MAX_DECODED_ENVELOPE_BYTES:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_ENVELOPE_TOO_LARGE,
            f"an envelope for {n} recipients is {envelope_bytes} bytes; the bound is "
            f"MAX_DECODED_ENVELOPE_BYTES={MAX_DECODED_ENVELOPE_BYTES}",
        )
    expected_pub_len = (
        X25519_PUBLIC_KEY_LENGTH if kem == KEM_X25519 else MLKEM768X25519_PUBLIC_KEY_LENGTH
    )
    for i, pub in enumerate(recipient_public_keys):
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != expected_pub_len:
            raise EciesSealedPoeError(
                EciesSealedPoeError.INVALID_RECIPIENT_KEY,
                f"recipient_public_keys[{i}] MUST be exactly {expected_pub_len} bytes "
                f"for kem='{kem}'",
                index=i,
            )
        # Key generation never outputs a small-order X25519 point. Sealing to one
        # would give the classical path no secret at all and leave the hybrid
        # path on ML-KEM alone, so the key is refused, whichever KEM it is for.
        if is_low_order_x25519_public_key(bytes(pub[-X25519_PUBLIC_KEY_LENGTH:])):
            raise EciesSealedPoeError(
                EciesSealedPoeError.INVALID_RECIPIENT_KEY,
                f"recipient_public_keys[{i}] carries a small-order X25519 point",
                index=i,
            )
        if kem == KEM_MLKEM768X25519 and not mlkem768x25519_public_key_is_valid(bytes(pub)):
            raise EciesSealedPoeError(
                EciesSealedPoeError.INVALID_RECIPIENT_KEY,
                f"recipient_public_keys[{i}] fails the ML-KEM modulus check",
                index=i,
            )
    if fixed is None:
        return
    if len(fixed.ephemeral_secrets) != n:
        raise EciesSealedPoeError(
            EciesSealedPoeError.EPHEMERAL_SECRETS_COUNT_MISMATCH,
            f"ephemeral_secrets length={len(fixed.ephemeral_secrets)} must match "
            f"recipient_public_keys length={n}",
        )
    for i, secret in enumerate(fixed.ephemeral_secrets):
        if len(secret) != _EPHEMERAL_SECRET_LENGTH[kem]:
            raise EciesSealedPoeError(
                EciesSealedPoeError.INVALID_EPHEMERAL_SECRET_LENGTH,
                f"ephemeral_secrets[{i}] MUST be exactly {_EPHEMERAL_SECRET_LENGTH[kem]} bytes "
                f"for kem='{kem}', got {len(secret)}",
            )
    if len(fixed.cek) != CEK_LENGTH:
        raise EciesSealedPoeError(
            EciesSealedPoeError.INVALID_CEK_LENGTH,
            f"cek MUST be exactly {CEK_LENGTH} bytes, got {len(fixed.cek)}",
        )
    if len(fixed.nonce) != NONCE_LENGTH:
        raise EciesSealedPoeError(
            EciesSealedPoeError.NONCE_LENGTH_MISMATCH,
            f"nonce MUST be exactly {NONCE_LENGTH} bytes, got {len(fixed.nonce)}",
        )


@dataclass(frozen=True)
class SealPlan:
    """A seal whose inputs have all been judged, with nothing drawn or derived
    yet."""

    kem: str
    recipient_public_keys: Sequence[bytes]
    fixed: FixedSealSecrets | None
    hashes_hash: bytes


def plan_seal(
    *,
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
    fixed: FixedSealSecrets | None,
) -> SealPlan:
    """Typed rejections fire in a pinned order, all before any key work: the
    hash claim, the KEM identifier, the recipient list (present, not too many,
    not too large an envelope), each recipient key in turn, then (for a vector)
    the fixed secrets."""
    # Judged before anything else: an item whose hash claim cannot stand is not
    # sealed, whatever else is wrong with the call.
    hashes_hash = item_hashes_hash(hashes)
    _assert_seal_inputs(kem, recipient_public_keys, fixed)
    return SealPlan(
        kem=kem,
        recipient_public_keys=recipient_public_keys,
        fixed=fixed,
        hashes_hash=hashes_hash,
    )


def _encapsulation(
    fixed: FixedSealSecrets | None, i: int
) -> Callable[[bytes], tuple[bytes, bytes]]:
    """X-Wing encapsulation for recipient ``i``: the library's, or the vector's
    over the randomness it fixes for that recipient."""
    if fixed is None:
        return xwing_encapsulate
    eseed, run = fixed.ephemeral_secrets[i], fixed.xwing_encapsulate
    return lambda public_key: run(public_key, eseed)


@dataclass(frozen=True)
class BuiltSealedEnvelope:
    """The sealed envelope plus the derived content payload key. The envelope
    (slots + slots_mac) depends only on the CEK, nonce, recipients, and item
    hashes, never the plaintext, so the buffered and the streaming seal share
    it and drive the same key over the same STREAM layout."""

    envelope: SealedEnvelope
    payload_key: bytes


def wrap_content_key(plan: SealPlan) -> BuiltSealedEnvelope:
    """The key work of a seal: draws the CEK and the nonce and wraps the CEK to
    every recipient. With fixed secrets, every random input is taken from them
    and the slots keep the order of the recipients, so the output is a pure
    function of the arguments."""
    kem, fixed = plan.kem, plan.fixed
    cek = fixed.cek if fixed is not None else secrets.token_bytes(CEK_LENGTH)
    nonce = fixed.nonce if fixed is not None else secrets.token_bytes(NONCE_LENGTH)

    slots: list[SealedSlot] = []
    for i, pub_r in enumerate(plan.recipient_public_keys):
        if kem == KEM_X25519:
            priv_eph = fixed.ephemeral_secrets[i] if fixed is not None else None
            slots.append(wrap_slot_x25519(nonce, bytes(pub_r), priv_eph, cek))
        else:
            slots.append(
                _wrap_slot_mlkem768x25519(nonce, bytes(pub_r), _encapsulation(fixed, i), cek)
            )

    # Per-slot KEK uniqueness is the safety condition for the zero-nonce wrap,
    # so repeated KEM material is refused before anything is committed.
    assert_unique_slot_kem_material(slots, kem)
    # Anonymity invariant: the slots are permuted before the transcript is
    # built, so the MAC binds the on-wire order.
    if fixed is None:
        slots = _csprng_shuffle(slots)

    # Slot-set MAC binds the slots transcript hash (header fields + slot bytes
    # + the item's hashes_hash) to the CEK.
    slots_mac = slots_mac_from_hash(cek, compute_slots_hash(nonce, slots, kem, plan.hashes_hash))
    envelope = SealedEnvelope(
        scheme=1,
        aead=AEAD_CHACHA20_POLY1305_STREAM64K,
        kem=kem,
        nonce=nonce,
        slots=tuple(slots),
        slots_mac=slots_mac,
    )
    # Content is encrypted in the segmented STREAM format under a payload key
    # derived from the CEK (never the CEK directly), salted by the
    # envelope-unique nonce. The per-chunk AAD is empty: all context is bound
    # transitively, since the CEK is committed to the full header (including
    # hashes_hash) by slots_mac.
    return BuiltSealedEnvelope(envelope=envelope, payload_key=slots_payload_key(cek, nonce))


def seal_buffered(
    *,
    plaintext: bytes,
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
    fixed: FixedSealSecrets | None = None,
) -> SealedPoeOutput:
    """The buffered seal behind :func:`ecies_sealed_poe_wrap` and its vector
    twin."""
    plan = plan_seal(
        recipient_public_keys=recipient_public_keys, hashes=hashes, kem=kem, fixed=fixed
    )
    # The record will say that this ciphertext holds the content `hashes` names.
    # Sealing anything else would publish a claim no recipient can confirm, so
    # it is refused before a key is drawn or anything is encrypted.
    if not content_matches_hashes(hashes, plaintext):
        raise EciesSealedPoeError(
            EciesSealedPoeError.CONTENT_HASH_MISMATCH,
            "plaintext does not match the digests in hashes",
        )
    built = wrap_content_key(plan)
    return SealedPoeOutput(
        envelope=built.envelope, ciphertext=stream_seal(built.payload_key, plaintext)
    )


def ecies_sealed_poe_wrap(
    *,
    plaintext: bytes,
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
) -> SealedPoeOutput:
    """Seal ``plaintext`` to every key in ``recipient_public_keys``.

    ``hashes`` is the item's complete hashes map (registered algorithm id to
    digest). Its labelled digest is bound into the slots transcript, so the
    on-chain ``slots_mac`` commits to this item's hash claim, and the plaintext
    must be the one these digests name, or nothing is sealed.

    ``kem`` is the KEM every slot is wrapped under; each recipient key must be
    a public key of that KEM. ``"mlkem768x25519"`` is the one to choose unless
    a recipient only has a classical key.

    The content key, the nonce and the per-recipient KEM randomness are drawn
    fresh on every call, and the slots are shuffled so their order says nothing
    about the recipients.

    Raises :class:`EciesSealedPoeError`, in this order and before anything is
    drawn or derived: the hash claim (``UNSUPPORTED_HASH_ALG``,
    ``HASH_DIGEST_LENGTH_MISMATCH``, ``ENC_REQUIRES_CONTENT_HASH``), the KEM,
    the recipient list (``ENC_SLOTS_EMPTY``, ``ENC_SLOTS_TOO_MANY``,
    ``ENC_ENVELOPE_TOO_LARGE``), each key in list order
    (``INVALID_RECIPIENT_KEY`` with its ``index``: a wrong length, a
    small-order X25519 point, an ML-KEM key that fails the modulus check), then
    the content against ``hashes`` (``CONTENT_HASH_MISMATCH``).
    """
    return seal_buffered(
        plaintext=plaintext, recipient_public_keys=recipient_public_keys, hashes=hashes, kem=kem
    )
