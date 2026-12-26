"""The wire shapes of ``enc.scheme 1`` and the bounds a reader puts on them.

Wire-field names: scheme, aead, kem, nonce, slots, slots_mac, passphrase.

Two KEM branches share one envelope shape, discriminated on the
envelope-level ``kem`` field:

* ``kem == "x25519"``: classical ECIES. Per slot ``epk`` (32) + ``wrap`` (48).
* ``kem == "mlkem768x25519"``: X-Wing hybrid (ML-KEM-768 + X25519). Per slot
  the 1120-byte X-Wing ciphertext carried as a single byte string (``kem_ct``)
  + ``wrap`` (48). No per-slot ``epk``.

``SealedSlot`` is a single dataclass with optional fields; a slot is classical
when ``epk`` is present and hybrid when ``kem_ct`` is present.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

# Content-format identifier carried in `enc.aead`: RFC 8439 ChaCha20-Poly1305
# in the 64 KiB segmented STREAM layout (see `stream.py`). The sole registered
# content format under enc.scheme 1.
AEAD_CHACHA20_POLY1305_STREAM64K: Final[str] = "chacha20-poly1305-stream64k"

# The sole registered passphrase KDF under enc.scheme 1.
PASSPHRASE_KDF_ARGON2ID: Final[str] = "argon2id"  # noqa: S105 (a KDF name, not a secret)

KEM_X25519: Final[str] = "x25519"
KEM_MLKEM768X25519: Final[str] = "mlkem768x25519"

X25519_PUBLIC_KEY_LENGTH: Final[int] = 32
# Both KEMs take a 32-byte secret: an X25519 scalar, or the X-Wing seed.
RECIPIENT_SECRET_KEY_LENGTH: Final[int] = 32
CEK_LENGTH: Final[int] = 32
NONCE_LENGTH: Final[int] = 24
WRAP_LENGTH: Final[int] = 48
SLOTS_MAC_LENGTH: Final[int] = 32

# X-Wing (ML-KEM-768 + X25519) component sizes, per draft-connolly-cfrg-xwing-kem
# / FIPS 203 / RFC 7748.
MLKEM768X25519_PUBLIC_KEY_LENGTH: Final[int] = 1216
MLKEM768X25519_ENC_LENGTH: Final[int] = 1120
MLKEM768X25519_ESEED_LENGTH: Final[int] = 64

# Resource bounds a reader enforces BEFORE invoking any KEM/AEAD primitive, so
# a malformed envelope cannot drive unbounded work. Both are deployment-pinned
# reference constants (not wire fields); deployments MAY tighten them. They sit
# far above the ~16 KiB Cardano transaction-metadata ceiling that bounds honest
# records, so a conformant record never trips them. Sealing applies them too:
# an envelope above one of them is refused by the record encoder and by every
# recipient, so nothing is sealed for a record nobody could use.
#   * MAX_SLOTS: the maximum slot count.
#   * MAX_DECODED_ENVELOPE_BYTES: the size of the whole `enc` map as a record
#     carries it (see `sealed_envelope_encoded_length`).
MAX_SLOTS: Final[int] = 1024
MAX_DECODED_ENVELOPE_BYTES: Final[int] = 65536


# Per-slot wire shape, discriminated on field presence (the `kem` identifier is
# hoisted to envelope scope, since every slot shares it):
#   • x25519:         { epk: bstr(32), wrap: bstr(48) }      → epk set, kem_ct None
#   • mlkem768x25519: { kem_ct: bstr(1120), wrap: bstr(48) } → kem_ct set, epk None
@dataclass(frozen=True)
class SealedSlot:
    wrap: bytes
    epk: bytes | None = None
    kem_ct: bytes | None = None


# Sealed envelope wire shape (slots path).
@dataclass(frozen=True)
class SealedEnvelope:
    scheme: int  # MUST be 1
    aead: str
    kem: str
    nonce: bytes
    slots: tuple[SealedSlot, ...]
    slots_mac: bytes


@dataclass(frozen=True)
class SealedPoeOutput:
    envelope: SealedEnvelope
    ciphertext: bytes


# Argon2id work-factor parameters as carried on the wire (`enc.passphrase.params`).
@dataclass(frozen=True)
class Argon2idParams:
    m: int  # memory, KiB
    t: int  # iterations
    p: int  # parallelism


# Sealed envelope wire shape (passphrase path): no slots, no slots_mac; the key
# commitment lives in the 32-byte header inside the ciphertext blob.
@dataclass(frozen=True)
class PassphraseEnvelope:
    scheme: int  # MUST be 1
    aead: str
    nonce: bytes
    alg: str
    salt: bytes
    params: Argon2idParams


@dataclass(frozen=True)
class PassphraseSealedPoeOutput:
    envelope: PassphraseEnvelope
    # commitment(32) || STREAM chunks: one blob, one URI, one fetch.
    ciphertext: bytes


# A CBOR head: one byte, plus 1, 2, 4 or 8 bytes for an argument of 24 or more.
def _head_length(argument: int) -> int:
    if argument < 24:
        return 1
    if argument < 0x100:
        return 2
    if argument < 0x1_0000:
        return 3
    if argument < 0x1_0000_0000:
        return 5
    return 9


# A byte string, or a text string, of `length` bytes.
def _string_length(length: int) -> int:
    return _head_length(length) + length


def _text(value: str) -> int:
    return _string_length(len(value.encode("utf-8")))


def sealed_envelope_encoded_length(envelope: SealedEnvelope) -> int:
    """Bytes of the canonical CBOR encoding of the whole ``enc`` map of a
    slots-path envelope, keys and length headers included.

    The structural validator measures the same bytes, so a record that one
    layer accepts is never too large for the other. The length is counted,
    never built: this runs on an envelope nobody has checked yet, and a hostile
    one must not make the reader allocate its size again before being refused.

    Each slot counts as the two-entry map its KEM defines (``epk`` or
    ``kem_ct``, and ``wrap``), with the byte lengths the slot actually has; a
    field that is missing counts as empty.
    """
    kem_field = "epk" if envelope.kem == KEM_X25519 else "kem_ct"
    slots = _head_length(len(envelope.slots))
    for slot in envelope.slots:
        material = slot.epk if envelope.kem == KEM_X25519 else slot.kem_ct
        slots += (
            1
            + _text(kem_field)
            + _string_length(len(material) if material is not None else 0)
            + _text("wrap")
            + _string_length(len(slot.wrap))
        )
    return (
        1
        + _text("scheme")
        + _head_length(envelope.scheme)
        + _text("aead")
        + _text(envelope.aead)
        + _text("kem")
        + _text(envelope.kem)
        + _text("nonce")
        + _string_length(len(envelope.nonce))
        + _text("slots")
        + slots
        + _text("slots_mac")
        + _string_length(len(envelope.slots_mac))
    )


def empty_envelope_of(kem: str, slot_count: int) -> SealedEnvelope:
    """An envelope with ``slot_count`` empty-valued slots of ``kem``: every
    field has the length the sealed one will have, which is all its encoded
    size depends on."""
    wrap = bytes(WRAP_LENGTH)
    slot = (
        SealedSlot(wrap=wrap, epk=bytes(X25519_PUBLIC_KEY_LENGTH))
        if kem == KEM_X25519
        else SealedSlot(wrap=wrap, kem_ct=bytes(MLKEM768X25519_ENC_LENGTH))
    )
    return SealedEnvelope(
        scheme=1,
        aead=AEAD_CHACHA20_POLY1305_STREAM64K,
        kem=kem,
        nonce=bytes(NONCE_LENGTH),
        slots=(slot,) * slot_count,
        slots_mac=bytes(SLOTS_MAC_LENGTH),
    )


def kem_material(slot: SealedSlot, kem: str) -> bytes:
    """The bytes of a slot that fix its key-encryption key: ``epk`` under
    ``x25519``, ``kem_ct`` under the hybrid KEM; empty when the field is
    missing."""
    material = slot.epk if kem == KEM_X25519 else slot.kem_ct
    return material if material is not None else b""


def kem_material_field(kem: str) -> str:
    return "epk" if kem == KEM_X25519 else "kem_ct"
