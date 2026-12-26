"""Sealed-PoE construction errors.

Codes whose concept exists in the wire error-code registry reuse the registry
string verbatim (UNSUPPORTED_ENVELOPE_SCHEME, UNSUPPORTED_AEAD_ALG,
ENC_PASSPHRASE_EMPTY, ...), so a consumer correlating construction failures
with validator and verifier reports sees one vocabulary. Conditions that exist
only at the construction API boundary (raw caller-input lengths, a plaintext
that is not the one the item's hashes name) carry construction-local names
with no wire counterpart.
"""

from __future__ import annotations

from typing import Final


class EciesSealedPoeError(Exception):
    """A call or an envelope the construction refuses, named by ``code``.

    ``index`` is set for ``INVALID_RECIPIENT_KEY``: the position of the key in
    the list it came in.
    """

    # Wire-registry codes (same concept, same string).
    ENC_SLOTS_EMPTY = "ENC_SLOTS_EMPTY"
    ENC_SLOTS_MAC_INVALID_LENGTH = "ENC_SLOTS_MAC_INVALID_LENGTH"
    # Two slots carry identical per-slot KEM material (duplicate `epk` for
    # x25519, or duplicate `kem_ct` for the hybrid path). The zero-nonce
    # per-slot wrap is sound only under per-slot KEK uniqueness; repeated KEM
    # material can repeat the (KEK, nonce) pair, so such an envelope is
    # rejected before any decapsulation.
    ENC_SLOTS_DUPLICATE_KEM_MATERIAL = "ENC_SLOTS_DUPLICATE_KEM_MATERIAL"
    # Resource bounds tripped before any KEM/AEAD primitive: more than MAX_SLOTS
    # slots, or an envelope larger than MAX_DECODED_ENVELOPE_BYTES.
    ENC_SLOTS_TOO_MANY = "ENC_SLOTS_TOO_MANY"
    ENC_ENVELOPE_TOO_LARGE = "ENC_ENVELOPE_TOO_LARGE"
    # An item carrying an encryption envelope MUST commit to its plaintext: the
    # construction refuses an empty `hashes` map (there would be nothing for
    # the transcript's hashes_hash to bind).
    ENC_REQUIRES_CONTENT_HASH = "ENC_REQUIRES_CONTENT_HASH"
    ENC_PASSPHRASE_EMPTY = "ENC_PASSPHRASE_EMPTY"  # noqa: S105
    ENC_PASSPHRASE_UNNORMALIZABLE = "ENC_PASSPHRASE_UNNORMALIZABLE"  # noqa: S105
    ENC_PASSPHRASE_ALG_UNSUPPORTED = "ENC_PASSPHRASE_ALG_UNSUPPORTED"  # noqa: S105
    ENC_PASSPHRASE_SALT_TOO_SHORT = "ENC_PASSPHRASE_SALT_TOO_SHORT"  # noqa: S105
    ENC_PASSPHRASE_SALT_TOO_LONG = "ENC_PASSPHRASE_SALT_TOO_LONG"  # noqa: S105
    ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW = "ENC_PASSPHRASE_ARGON2_PARAMS_TOO_LOW"  # noqa: S105
    ENC_PASSPHRASE_PARAMS_EXCEED_POLICY = "ENC_PASSPHRASE_PARAMS_EXCEED_POLICY"  # noqa: S105
    HASH_DIGEST_LENGTH_MISMATCH = "HASH_DIGEST_LENGTH_MISMATCH"
    KEM_EPK_LENGTH_MISMATCH = "KEM_EPK_LENGTH_MISMATCH"
    KEM_CT_LENGTH_MISMATCH = "KEM_CT_LENGTH_MISMATCH"
    NONCE_LENGTH_MISMATCH = "NONCE_LENGTH_MISMATCH"
    WRAP_LENGTH_MISMATCH = "WRAP_LENGTH_MISMATCH"
    UNSUPPORTED_ENVELOPE_SCHEME = "UNSUPPORTED_ENVELOPE_SCHEME"
    UNSUPPORTED_AEAD_ALG = "UNSUPPORTED_AEAD_ALG"
    UNSUPPORTED_HASH_ALG = "UNSUPPORTED_HASH_ALG"
    UNSUPPORTED_KEM_ALG = "UNSUPPORTED_KEM_ALG"
    KDF_DERIVATION_FAILED = "KDF_DERIVATION_FAILED"
    # Construction-local codes (no wire counterpart).
    CONTENT_HASH_MISMATCH = "CONTENT_HASH_MISMATCH"
    INVALID_CEK_LENGTH = "INVALID_CEK_LENGTH"
    INVALID_EPHEMERAL_SECRET_LENGTH = "INVALID_EPHEMERAL_SECRET_LENGTH"  # noqa: S105
    EPHEMERAL_SECRETS_COUNT_MISMATCH = "EPHEMERAL_SECRETS_COUNT_MISMATCH"
    INVALID_RECIPIENT_KEY = "INVALID_RECIPIENT_KEY"
    INVALID_PASSPHRASE_PARAMS = "INVALID_PASSPHRASE_PARAMS"  # noqa: S105
    PASSPHRASE_INPUT_TOO_LONG = "PASSPHRASE_INPUT_TOO_LONG"  # noqa: S105

    def __init__(self, code: str, message: str, *, index: int | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code
        self.index: int | None = index


# Why a sealed item did not open. These are diagnostics for the holder of the
# key or passphrase; a service answering callers it does not trust gives them
# one generic failure whichever of these fired.
#
#   WRONG_RECIPIENT_KEY    no slot opens under any supplied key
#   TAMPERED_HEADER        a slot opens, but the header does not hold together
#   TAMPERED_CIPHERTEXT    the ciphertext is cut, altered or extended, or (on
#                          the passphrase path) the passphrase is wrong
#   CONTENT_HASH_MISMATCH  everything authenticated, and the plaintext is not
#                          the one the item's `hashes` name
UNWRAP_REASON_WRONG_RECIPIENT_KEY: Final[str] = "WRONG_RECIPIENT_KEY"
UNWRAP_REASON_TAMPERED_HEADER: Final[str] = "TAMPERED_HEADER"
UNWRAP_REASON_TAMPERED_CIPHERTEXT: Final[str] = "TAMPERED_CIPHERTEXT"
UNWRAP_REASON_CONTENT_HASH_MISMATCH: Final[str] = "CONTENT_HASH_MISMATCH"


class SealedStreamError(Exception):
    """Ends the plaintext stream of an item that did not open; ``reason`` is one
    of the ``UNWRAP_REASON_*`` values. See the stream openers."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason: str = reason
