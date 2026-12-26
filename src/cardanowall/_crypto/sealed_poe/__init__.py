"""``enc.scheme 1`` sealed-PoE: sealing to recipient keys or a passphrase, and
opening.

The construction binds the item's plaintext-hash claim: every seal, open and
trial decryption takes the item's ``hashes`` map. Its labelled digest is
committed inside the slots transcript (and the passphrase transcript), so an
envelope spliced onto a different hash claim fails the on-chain MAC match
before any ciphertext fetch; and a plaintext counts as opened only when it
matches every digest the map carries.

The functions that seal with fixed secrets live in ``cardanowall.testing``.
"""

from .content_hashes import assert_item_hashes, content_matches_hashes
from .envelope import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    KEM_MLKEM768X25519,
    KEM_X25519,
    MAX_DECODED_ENVELOPE_BYTES,
    MAX_SLOTS,
    PASSPHRASE_KDF_ARGON2ID,
    Argon2idParams,
    PassphraseEnvelope,
    PassphraseSealedPoeOutput,
    SealedEnvelope,
    SealedPoeOutput,
    SealedSlot,
    sealed_envelope_encoded_length,
)
from .errors import (
    UNWRAP_REASON_CONTENT_HASH_MISMATCH,
    UNWRAP_REASON_TAMPERED_CIPHERTEXT,
    UNWRAP_REASON_TAMPERED_HEADER,
    UNWRAP_REASON_WRONG_RECIPIENT_KEY,
    EciesSealedPoeError,
    SealedStreamError,
)
from .passphrase import (
    CEK_OPEN_FAILED_BLOB,
    CEK_OPEN_FAILED_KEY_COMMITMENT,
    MIN_PASSPHRASE_BLOB_LENGTH,
    PASSPHRASE_ARGON2_CEILING,
    PASSPHRASE_ARGON2_M_MIN,
    PASSPHRASE_ARGON2_P_MIN,
    PASSPHRASE_ARGON2_T_MIN,
    PASSPHRASE_SALT_MAX_BYTES,
    PASSPHRASE_SALT_MIN_BYTES,
    PassphraseCekOpenResult,
    PassphraseOpenLimits,
    derive_passphrase_cek,
    open_with_passphrase_cek,
    passphrase_sealed_poe_open,
    passphrase_sealed_poe_open_stream,
    passphrase_sealed_poe_seal,
    passphrase_sealed_poe_seal_stream,
)
from .stream_body import SealedPoeStream
from .stream_seal import ecies_sealed_poe_seal_stream, ecies_sealed_poe_unwrap_stream
from .transcript import (
    CARDANO_POE_HASH_PREFIX_ITEM_HASHES,
    CARDANO_POE_HASH_PREFIX_PASSPHRASE_TRANSCRIPT,
    CARDANO_POE_HASH_PREFIX_SLOTS_TRANSCRIPT,
    CARDANO_POE_HASH_PREFIX_X25519_KEK_SALT,
    CARDANO_POE_HASH_PREFIX_XWING_KEK_SALT,
    CARDANO_POE_HKDF_INFO_KEK,
    CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
    CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC,
    CARDANO_POE_HKDF_INFO_PAYLOAD,
    CARDANO_POE_HKDF_INFO_PAYLOAD_PASSPHRASE,
    CARDANO_POE_HKDF_INFO_SLOTS_MAC,
    item_hashes_hash,
)
from .unwrap import (
    TRIAL_DECRYPT_KIND_MATCH,
    TRIAL_DECRYPT_KIND_NO_MATCH,
    RecipientKeyBundle,
    TrialDecryptOnlyResult,
    UnwrapResult,
    ecies_sealed_poe_trial_decrypt,
    ecies_sealed_poe_unwrap,
)
from .wrap import ecies_sealed_poe_wrap

__all__ = [
    "AEAD_CHACHA20_POLY1305_STREAM64K",
    "CARDANO_POE_HASH_PREFIX_ITEM_HASHES",
    "CARDANO_POE_HASH_PREFIX_PASSPHRASE_TRANSCRIPT",
    "CARDANO_POE_HASH_PREFIX_SLOTS_TRANSCRIPT",
    "CARDANO_POE_HASH_PREFIX_X25519_KEK_SALT",
    "CARDANO_POE_HASH_PREFIX_XWING_KEK_SALT",
    "CARDANO_POE_HKDF_INFO_KEK",
    "CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519",
    "CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC",
    "CARDANO_POE_HKDF_INFO_PAYLOAD",
    "CARDANO_POE_HKDF_INFO_PAYLOAD_PASSPHRASE",
    "CARDANO_POE_HKDF_INFO_SLOTS_MAC",
    "CEK_OPEN_FAILED_BLOB",
    "CEK_OPEN_FAILED_KEY_COMMITMENT",
    "KEM_MLKEM768X25519",
    "KEM_X25519",
    "MAX_DECODED_ENVELOPE_BYTES",
    "MAX_SLOTS",
    "MIN_PASSPHRASE_BLOB_LENGTH",
    "PASSPHRASE_ARGON2_CEILING",
    "PASSPHRASE_ARGON2_M_MIN",
    "PASSPHRASE_ARGON2_P_MIN",
    "PASSPHRASE_ARGON2_T_MIN",
    "PASSPHRASE_KDF_ARGON2ID",
    "PASSPHRASE_SALT_MAX_BYTES",
    "PASSPHRASE_SALT_MIN_BYTES",
    "TRIAL_DECRYPT_KIND_MATCH",
    "TRIAL_DECRYPT_KIND_NO_MATCH",
    "UNWRAP_REASON_CONTENT_HASH_MISMATCH",
    "UNWRAP_REASON_TAMPERED_CIPHERTEXT",
    "UNWRAP_REASON_TAMPERED_HEADER",
    "UNWRAP_REASON_WRONG_RECIPIENT_KEY",
    "Argon2idParams",
    "EciesSealedPoeError",
    "PassphraseCekOpenResult",
    "PassphraseEnvelope",
    "PassphraseOpenLimits",
    "PassphraseSealedPoeOutput",
    "RecipientKeyBundle",
    "SealedEnvelope",
    "SealedPoeOutput",
    "SealedPoeStream",
    "SealedSlot",
    "SealedStreamError",
    "TrialDecryptOnlyResult",
    "UnwrapResult",
    "assert_item_hashes",
    "content_matches_hashes",
    "derive_passphrase_cek",
    "ecies_sealed_poe_seal_stream",
    "ecies_sealed_poe_trial_decrypt",
    "ecies_sealed_poe_unwrap",
    "ecies_sealed_poe_unwrap_stream",
    "ecies_sealed_poe_wrap",
    "item_hashes_hash",
    "open_with_passphrase_cek",
    "passphrase_sealed_poe_open",
    "passphrase_sealed_poe_open_stream",
    "passphrase_sealed_poe_seal",
    "passphrase_sealed_poe_seal_stream",
    "sealed_envelope_encoded_length",
]
