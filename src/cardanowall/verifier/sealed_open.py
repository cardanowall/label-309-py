"""Opening a sealed item: the one place the verifier calls the sealed-PoE
primitives.

The primitives answer in their own vocabulary, and differently for the two
key paths. Here every answer becomes one of a few outcomes the verifier
reasons about. The primitives compare the plaintext with the item's digests
themselves and hand it out only when it matches, so nothing is hashed here.

Nothing here waits for anything, and some of it takes long: the callers run
it off the event loop.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from cardanowall._crypto.passphrase import PassphraseNormalizationError, normalize_passphrase
from cardanowall._crypto.sealed_poe import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    CEK_OPEN_FAILED_KEY_COMMITMENT,
    MIN_PASSPHRASE_BLOB_LENGTH,
    UNWRAP_REASON_CONTENT_HASH_MISMATCH,
    UNWRAP_REASON_TAMPERED_CIPHERTEXT,
    UNWRAP_REASON_TAMPERED_HEADER,
    Argon2idParams,
    EciesSealedPoeError,
    PassphraseEnvelope,
    SealedEnvelope,
    SealedSlot,
    derive_passphrase_cek,
    ecies_sealed_poe_unwrap,
    open_with_passphrase_cek,
)
from cardanowall.poe_standard import EncryptionEnvelope, ErrorCode

Hashes = Mapping[str, bytes]


@dataclass(frozen=True, repr=False)
class Opened:
    """Decrypted, and the plaintext has the digests the item commits to."""

    plaintext: bytes

    def __repr__(self) -> str:
        return f"Opened(plaintext=<redacted; {len(self.plaintext)} byte(s)>)"


@dataclass(frozen=True)
class Unopened:
    """``other_plaintext``: decrypted to bytes that do not have the digests.
    ``not_a_recipient``: slots path, no slot accepts any of the keys.
    ``header_altered``: slots path, a slot opened and the authenticated header
    does not hold. ``key_commitment_mismatch``: passphrase path, the key does
    not reproduce the commitment the blob begins with; a mistyped passphrase
    and an altered blob look the same. ``stream_broken``: the key is right
    and the ciphertext stream is not intact."""

    kind: Literal[
        "other_plaintext",
        "not_a_recipient",
        "header_altered",
        "key_commitment_mismatch",
        "stream_broken",
    ]


@dataclass(frozen=True)
class InputFailure:
    """The primitives refused the input before doing any work."""

    code: ErrorCode
    message: str


OpenOutcome = Opened | Unopened | InputFailure


def _said(error: EciesSealedPoeError | PassphraseNormalizationError) -> str:
    return str(error).removeprefix(f"{error.code}: ")


# The refusals that have a code of their own in the report. Any other refusal
# happened before a key could be derived.
def _refusal(error: EciesSealedPoeError | PassphraseNormalizationError) -> InputFailure:
    if error.code == "ENC_PASSPHRASE_UNNORMALIZABLE":
        return InputFailure("ENC_PASSPHRASE_UNNORMALIZABLE", _said(error))
    if error.code == "ENC_PASSPHRASE_EMPTY":
        return InputFailure("ENC_PASSPHRASE_EMPTY", _said(error))
    return InputFailure("KDF_DERIVATION_FAILED", _said(error))


def is_slots_path(enc: EncryptionEnvelope) -> bool:
    """Whether the item is sealed to recipient keys (``enc.slots``) rather
    than to a passphrase."""
    return isinstance(enc.get("slots"), list)


def sealed_envelope_from_parsed(enc: EncryptionEnvelope) -> SealedEnvelope | None:
    """The envelope of the slots path as the primitives take it, or ``None``
    for a block that is none. A validated record always has one."""
    if enc.get("scheme") != 1 or enc.get("aead") != AEAD_CHACHA20_POLY1305_STREAM64K:
        return None
    nonce = enc.get("nonce")
    slots_mac = enc.get("slots_mac")
    raw_slots = enc.get("slots")
    kem = enc.get("kem")
    if nonce is None or slots_mac is None or not raw_slots:
        return None
    if kem not in ("x25519", "mlkem768x25519"):
        return None
    slots: list[SealedSlot] = []
    for slot in raw_slots:
        wrap = slot.get("wrap")
        material = slot.get("epk") if kem == "x25519" else slot.get("kem_ct")
        if material is None or wrap is None:
            return None
        slots.append(
            SealedSlot(wrap=wrap, epk=material)
            if kem == "x25519"
            else SealedSlot(wrap=wrap, kem_ct=material)
        )
    return SealedEnvelope(
        scheme=1,
        aead=AEAD_CHACHA20_POLY1305_STREAM64K,
        kem=kem,
        nonce=nonce,
        slots=tuple(slots),
        slots_mac=slots_mac,
    )


def _passphrase_envelope(enc: EncryptionEnvelope) -> PassphraseEnvelope:
    block = enc["passphrase"]
    return PassphraseEnvelope(
        scheme=enc["scheme"],
        aead=enc["aead"],
        nonce=enc["nonce"],
        alg=block["alg"],
        salt=block["salt"],
        params=Argon2idParams(
            m=block["params"]["m"], t=block["params"]["t"], p=block["params"]["p"]
        ),
    )


def open_with_recipient_keys(
    *, enc: EncryptionEnvelope, hashes: Hashes, ciphertext: bytes, secret_keys: Sequence[bytes]
) -> OpenOutcome:
    """Open a slots-path blob with every recipient key of the keyring at once."""
    envelope = sealed_envelope_from_parsed(enc)
    # A validated record always has a readable envelope; one that has none
    # fails the way an altered header does.
    if envelope is None:
        return Unopened("header_altered")
    try:
        result = ecies_sealed_poe_unwrap(
            envelope=envelope,
            ciphertext=ciphertext,
            hashes=hashes,
            recipient_secret_keys=list(secret_keys),
        )
    except EciesSealedPoeError as refused:
        return _refusal(refused)
    if result.matched and result.plaintext is not None:
        return Opened(result.plaintext)
    if result.reason == UNWRAP_REASON_TAMPERED_HEADER:
        return Unopened("header_altered")
    if result.reason == UNWRAP_REASON_TAMPERED_CIPHERTEXT:
        return Unopened("stream_broken")
    if result.reason == UNWRAP_REASON_CONTENT_HASH_MISMATCH:
        return Unopened("other_plaintext")
    return Unopened("not_a_recipient")


def passphrase_refusal(passphrase: str) -> InputFailure | None:
    """Why a passphrase cannot be used at all, or ``None`` when it can. This
    costs nothing and needs no ciphertext, so it is asked before anything is
    fetched."""
    try:
        normalize_passphrase(passphrase)
    except PassphraseNormalizationError as refused:
        return _refusal(refused)
    return None


#: A passphrase-path blob is a 32-byte key commitment followed by the stream,
#: and the shortest stream is the 16-byte tag of one empty chunk.
_SHORTEST_PASSPHRASE_BLOB: Final = MIN_PASSPHRASE_BLOB_LENGTH


def is_shorter_than_any_blob(blob: bytes) -> bool:
    """Whether the bytes are too short to be a passphrase-path blob under
    any key."""
    return len(blob) < _SHORTEST_PASSPHRASE_BLOB


@dataclass(frozen=True, repr=False)
class DerivedKey:
    cek: bytes

    def __repr__(self) -> str:
        return "DerivedKey(cek=<redacted>)"


def derive_key(*, enc: EncryptionEnvelope, passphrase: str) -> DerivedKey | InputFailure:
    """The key a passphrase gives for an envelope. This is the expensive step
    of the passphrase path (Argon2id, at least 64 MiB of memory) and does not
    depend on the ciphertext, so one key serves every copy of the blob."""
    try:
        return DerivedKey(
            derive_passphrase_cek(envelope=_passphrase_envelope(enc), passphrase=passphrase)
        )
    except EciesSealedPoeError as refused:
        return _refusal(refused)


def open_with_key(
    *, enc: EncryptionEnvelope, hashes: Hashes, blob: bytes, cek: bytes
) -> OpenOutcome:
    """Open a passphrase-path blob with a key from ``derive_key``."""
    try:
        result = open_with_passphrase_cek(
            envelope=_passphrase_envelope(enc), cek=cek, ciphertext=blob, hashes=hashes
        )
    except EciesSealedPoeError as refused:
        return _refusal(refused)
    if result.matched and result.plaintext is not None:
        return Opened(result.plaintext)
    if result.reason == UNWRAP_REASON_CONTENT_HASH_MISMATCH:
        return Unopened("other_plaintext")
    return Unopened(
        "key_commitment_mismatch"
        if result.failed == CEK_OPEN_FAILED_KEY_COMMITMENT
        else "stream_broken"
    )


__all__ = [
    "DerivedKey",
    "InputFailure",
    "OpenOutcome",
    "Opened",
    "Unopened",
    "derive_key",
    "is_shorter_than_any_blob",
    "is_slots_path",
    "open_with_key",
    "open_with_recipient_keys",
    "passphrase_refusal",
    "sealed_envelope_from_parsed",
]
