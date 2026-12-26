"""The key schedule and the transcripts of ``enc.scheme 1``.

The construction binds the item's plaintext-hash claim: every seal, open and
trial decryption takes the item's ``hashes`` map, and its labelled digest
(``hashes_hash``) is committed inside the slots transcript (and the passphrase
transcript), so an envelope spliced onto a different hash claim fails the
on-chain MAC match before any ciphertext fetch.
"""

from __future__ import annotations

import hashlib
import hmac as stdlib_hmac
from collections.abc import Mapping, Sequence
from typing import Final

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.kdf import hkdf_sha256
from cardanowall._crypto.passphrase import CARDANO_POE_PW_NORM_PROFILE

from .content_hashes import assert_item_hashes
from .envelope import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    KEM_X25519,
    PASSPHRASE_KDF_ARGON2ID,
    SLOTS_MAC_LENGTH,
    Argon2idParams,
    SealedSlot,
)

# HKDF info strings and SHA-256 prefix labels (KEK salts, transcripts, the
# item-hashes digest) are fixed protocol labels: exact ASCII, no terminator, no
# length prefix. Each is an internal building block of enc.scheme 1, never
# serialised on the wire and never registry-selectable. The set is collision-
# free and prefix-free; the byte-length invariants below pin the
# SCREAMING_SNAKE constants to the literals every conformant verifier hashes
# against.
CARDANO_POE_HKDF_INFO_KEK: Final[bytes] = b"cardano-poe-kek-v1"
# Hybrid (X-Wing) per-slot KEK label. Distinct from the classical label so a KEK
# derived under one KEM can never collide with the other. Reused verbatim as the
# per-slot wrap AEAD AAD, exactly as the classical path reuses its own label.
CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519: Final[bytes] = b"cardano-poe-kek-mlkem768x25519-v1"
CARDANO_POE_HKDF_INFO_SLOTS_MAC: Final[bytes] = b"cardano-poe-slots-mac-v1"
# SHA-256 prefix over the slots transcript; the resulting slots_hash is the
# constant-across-the-loop message the CEK-keyed HMAC signs.
CARDANO_POE_HASH_PREFIX_SLOTS_TRANSCRIPT: Final[bytes] = b"cardano-poe-slots-transcript-v1"
# HKDF info for the slots-path content payload_key (derived from the CEK; the
# content is never encrypted under the CEK directly).
CARDANO_POE_HKDF_INFO_PAYLOAD: Final[bytes] = b"cardano-poe-payload-v1"
# HKDF info for the passphrase-path content payload_key.
CARDANO_POE_HKDF_INFO_PAYLOAD_PASSPHRASE: Final[bytes] = b"cardano-poe-payload-passphrase-v1"
# SHA-256 prefixes for the per-slot KEK HKDF salts. Both KEMs use the same
# uniform shape, SHA-256(label || enc.nonce || <slot KEM material> || pub_R),
# binding a slot-unique value, the recipient public key, and the
# envelope-unique nonce, so a CSPRNG failure that repeats KEM randomness across
# envelopes degrades to linkability instead of repeating a (KEK, zero-nonce)
# wrap pair.
CARDANO_POE_HASH_PREFIX_X25519_KEK_SALT: Final[bytes] = b"cardano-poe-x25519-kek-salt-v1"
CARDANO_POE_HASH_PREFIX_XWING_KEK_SALT: Final[bytes] = b"cardano-poe-xwing-kek-salt-v1"
# SHA-256 prefix for the item-hashes digest bound into both transcripts.
CARDANO_POE_HASH_PREFIX_ITEM_HASHES: Final[bytes] = b"cardano-poe-item-hashes-v1"
# SHA-256 prefix for the passphrase-transcript hash and HKDF info for the
# passphrase commitment MAC key (the 32-byte header inside the ciphertext
# blob: the passphrase path's analogue of slots_mac, kept off-chain so a
# chain-only observer gets no offline passphrase-test oracle).
CARDANO_POE_HASH_PREFIX_PASSPHRASE_TRANSCRIPT: Final[bytes] = (
    b"cardano-poe-passphrase-transcript-v1"
)
CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC: Final[bytes] = b"cardano-poe-passphrase-mac-v1"

COMMITMENT_LENGTH: Final[int] = 32
_EMPTY_SALT: Final[bytes] = b""

if len(CARDANO_POE_HKDF_INFO_KEK) != 18:
    raise RuntimeError("CARDANO_POE_HKDF_INFO_KEK byte-length invariant violated (expected 18)")
if len(CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519) != 33:
    raise RuntimeError(
        "CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519 byte-length invariant violated (expected 33)"
    )
if len(CARDANO_POE_HKDF_INFO_SLOTS_MAC) != 24:
    raise RuntimeError(
        "CARDANO_POE_HKDF_INFO_SLOTS_MAC byte-length invariant violated (expected 24)"
    )
if len(CARDANO_POE_HASH_PREFIX_SLOTS_TRANSCRIPT) != 31:
    raise RuntimeError(
        "CARDANO_POE_HASH_PREFIX_SLOTS_TRANSCRIPT byte-length invariant violated (expected 31)"
    )
if len(CARDANO_POE_HKDF_INFO_PAYLOAD) != 22:
    raise RuntimeError("CARDANO_POE_HKDF_INFO_PAYLOAD byte-length invariant violated (expected 22)")
if len(CARDANO_POE_HKDF_INFO_PAYLOAD_PASSPHRASE) != 33:
    raise RuntimeError(
        "CARDANO_POE_HKDF_INFO_PAYLOAD_PASSPHRASE byte-length invariant violated (expected 33)"
    )
if len(CARDANO_POE_HASH_PREFIX_X25519_KEK_SALT) != 30:
    raise RuntimeError(
        "CARDANO_POE_HASH_PREFIX_X25519_KEK_SALT byte-length invariant violated (expected 30)"
    )
if len(CARDANO_POE_HASH_PREFIX_XWING_KEK_SALT) != 29:
    raise RuntimeError(
        "CARDANO_POE_HASH_PREFIX_XWING_KEK_SALT byte-length invariant violated (expected 29)"
    )
if len(CARDANO_POE_HASH_PREFIX_ITEM_HASHES) != 26:
    raise RuntimeError(
        "CARDANO_POE_HASH_PREFIX_ITEM_HASHES byte-length invariant violated (expected 26)"
    )
if len(CARDANO_POE_HASH_PREFIX_PASSPHRASE_TRANSCRIPT) != 36:
    raise RuntimeError(
        "CARDANO_POE_HASH_PREFIX_PASSPHRASE_TRANSCRIPT byte-length invariant violated (expected 36)"
    )
if len(CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC) != 29:
    raise RuntimeError(
        "CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC byte-length invariant violated (expected 29)"
    )


# Labelled digest of the item's complete `hashes` map (every algorithm entry,
# canonically encoded). Bound into both transcripts so a slots_mac (or a
# passphrase commitment) match confirms the envelope was sealed for THIS item's
# hash claim; an envelope spliced onto a different `hashes` map fails the match
# step before any ciphertext fetch. The map is judged first: a claim that
# cannot stand is refused, never digested.
def item_hashes_hash(hashes: Mapping[str, bytes]) -> bytes:
    assert_item_hashes(hashes)
    value: dict[str | int, CanonicalCborValue] = {
        alg: bytes(digest) for alg, digest in hashes.items()
    }
    return hashlib.sha256(
        CARDANO_POE_HASH_PREFIX_ITEM_HASHES + encode_canonical_cbor(value)
    ).digest()


# The slot array as bound under the `slots` key of SLOTS_TRANSCRIPT: the
# closed slot maps exactly as they appear on the wire. Single source of truth
# shared by wrap (compute) and unwrap/trial-decrypt (verify), so producer and
# verifier cannot diverge on the bytes the transcript commits to:
#
#   • x25519:         each slot → { epk: bstr(32), wrap: bstr(48) }
#   • mlkem768x25519: each slot → { kem_ct: bstr(1120), wrap: bstr(48) }
#
# Canonical-CBOR sorting orders each slot map's keys at encode time; the key
# set here is a set, never an ordering.
def slots_transcript_value(slots: Sequence[SealedSlot], kem: str) -> list[CanonicalCborValue]:
    value: list[CanonicalCborValue] = []
    if kem == KEM_X25519:
        for s in slots:
            x_entry: dict[str | int, CanonicalCborValue] = {
                "epk": s.epk if s.epk is not None else b"",
                "wrap": s.wrap,
            }
            value.append(x_entry)
    else:
        for s in slots:
            h_entry: dict[str | int, CanonicalCborValue] = {
                "kem_ct": s.kem_ct if s.kem_ct is not None else b"",
                "wrap": s.wrap,
            }
            value.append(h_entry)
    return value


# SLOTS_TRANSCRIPT is a closed seven-key map binding the slot set together with
# the cross-KEM header fields that fix how the slots are interpreted, and the
# item's plaintext-hash claim. It is hashed once to a 32-byte slots_hash that
# the CEK-keyed HMAC then signs. A relay that flips scheme / aead / kem / nonce
# (or splices the envelope onto a different hashes map) produces a different
# slots_hash, so the MAC fails. canonicalEncode determines map key order via
# the RFC 8949 §4.2.1 sort; the key set here is a set, never an ordering.
def slots_transcript(
    nonce: bytes, slots: Sequence[SealedSlot], kem: str, hashes_hash: bytes
) -> bytes:
    transcript: dict[str | int, CanonicalCborValue] = {
        "scheme": 1,
        "path": "slots",
        "aead": AEAD_CHACHA20_POLY1305_STREAM64K,
        "kem": kem,
        "nonce": nonce,
        "slots": slots_transcript_value(slots, kem),
        "hashes_hash": hashes_hash,
    }
    return encode_canonical_cbor(transcript)


def compute_slots_hash(
    nonce: bytes, slots: Sequence[SealedSlot], kem: str, hashes_hash: bytes
) -> bytes:
    return hashlib.sha256(
        CARDANO_POE_HASH_PREFIX_SLOTS_TRANSCRIPT + slots_transcript(nonce, slots, kem, hashes_hash)
    ).digest()


def slots_mac_from_hash(cek: bytes, slots_hash: bytes) -> bytes:
    hmac_key = hkdf_sha256(
        ikm=cek,
        salt=_EMPTY_SALT,
        info=CARDANO_POE_HKDF_INFO_SLOTS_MAC,
        length=32,
    )
    slots_mac = stdlib_hmac.new(hmac_key, slots_hash, hashlib.sha256).digest()
    if len(slots_mac) != SLOTS_MAC_LENGTH:
        raise RuntimeError(
            f"internal: slots_mac length={len(slots_mac)}, expected {SLOTS_MAC_LENGTH}"
        )
    return slots_mac


def slots_payload_key(cek: bytes, nonce: bytes) -> bytes:
    return hkdf_sha256(
        ikm=cek,
        salt=nonce,
        info=CARDANO_POE_HKDF_INFO_PAYLOAD,
        length=32,
    )


def passphrase_payload_key(cek: bytes, nonce: bytes) -> bytes:
    return hkdf_sha256(
        ikm=cek,
        salt=nonce,
        info=CARDANO_POE_HKDF_INFO_PAYLOAD_PASSPHRASE,
        length=32,
    )


# Per-slot KEK HKDF salts: SHA-256(label || enc.nonce || <slot KEM material> ||
# pub_R). The slot's own KEM material anchors the KEK to a slot-unique value;
# the recipient public key binds it to the specific recipient (defeating
# confused-deputy relay of a slot's KEM material against another recipient);
# the envelope-unique nonce anchors it to one envelope. Computed outside the
# KEM, over the slot's own wire bytes, so X-Wing is held as a black box.
def x25519_kek_salt(nonce: bytes, epk: bytes, pub_r: bytes) -> bytes:
    return hashlib.sha256(CARDANO_POE_HASH_PREFIX_X25519_KEK_SALT + nonce + epk + pub_r).digest()


def xwing_kek_salt(nonce: bytes, kem_ct: bytes, pub_r: bytes) -> bytes:
    return hashlib.sha256(CARDANO_POE_HASH_PREFIX_XWING_KEK_SALT + nonce + kem_ct + pub_r).digest()


# PASSPHRASE_TRANSCRIPT is a closed six-key map (with `passphrase` itself a
# closed sub-map) binding the KDF parameters, the header fields, and the item's
# hash claim into the in-ciphertext commitment. The `normalization` value is a
# scheme-fixed constant pinning the profile the CEK was derived under; it is
# never serialised on the wire.
def passphrase_transcript(
    nonce: bytes, salt: bytes, params: Argon2idParams, hashes_hash: bytes
) -> bytes:
    transcript: dict[str | int, CanonicalCborValue] = {
        "scheme": 1,
        "path": "passphrase",
        "aead": AEAD_CHACHA20_POLY1305_STREAM64K,
        "nonce": nonce,
        "hashes_hash": hashes_hash,
        "passphrase": {
            "alg": PASSPHRASE_KDF_ARGON2ID,
            "salt": salt,
            "params": {"m": params.m, "t": params.t, "p": params.p},
            "normalization": CARDANO_POE_PW_NORM_PROFILE,
        },
    }
    return encode_canonical_cbor(transcript)


def compute_pw_hash(nonce: bytes, salt: bytes, params: Argon2idParams, hashes_hash: bytes) -> bytes:
    return hashlib.sha256(
        CARDANO_POE_HASH_PREFIX_PASSPHRASE_TRANSCRIPT
        + passphrase_transcript(nonce, salt, params, hashes_hash)
    ).digest()


def passphrase_commitment(cek: bytes, pw_hash: bytes) -> bytes:
    mac_key = hkdf_sha256(
        ikm=cek,
        salt=_EMPTY_SALT,
        info=CARDANO_POE_HKDF_INFO_PASSPHRASE_MAC,
        length=32,
    )
    commitment = stdlib_hmac.new(mac_key, pw_hash, hashlib.sha256).digest()
    if len(commitment) != COMMITMENT_LENGTH:
        raise RuntimeError(
            f"internal: commitment length={len(commitment)}, expected {COMMITMENT_LENGTH}"
        )
    return commitment
