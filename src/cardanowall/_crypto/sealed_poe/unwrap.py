"""Opening a slots-path envelope: buffered open and trial decryption.

Reasons a sealed item did not open are diagnostics for the key holder. A
service answering callers it does not trust gives one generic failure
whichever reason fired, since the distinctions between them form an oracle.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from cardanowall._crypto.aead import AeadVerificationError, chacha20_poly1305_decrypt
from cardanowall._crypto.compare_ct import compare_ct
from cardanowall._crypto.kdf import hkdf_sha256
from cardanowall._crypto.kem import X25519LowOrderPointError, x25519_ecdh, x25519_public_key
from cardanowall._crypto.mlkem768x25519 import xwing_decapsulate, xwing_keygen
from cardanowall._crypto.stream import StreamTamperedError, stream_open

from .content_hashes import content_matches_hashes
from .envelope import (
    AEAD_CHACHA20_POLY1305_STREAM64K,
    KEM_MLKEM768X25519,
    KEM_X25519,
    MAX_DECODED_ENVELOPE_BYTES,
    MAX_SLOTS,
    MLKEM768X25519_ENC_LENGTH,
    NONCE_LENGTH,
    RECIPIENT_SECRET_KEY_LENGTH,
    SLOTS_MAC_LENGTH,
    WRAP_LENGTH,
    X25519_PUBLIC_KEY_LENGTH,
    SealedEnvelope,
    kem_material,
    kem_material_field,
    sealed_envelope_encoded_length,
)
from .errors import (
    UNWRAP_REASON_CONTENT_HASH_MISMATCH,
    UNWRAP_REASON_TAMPERED_CIPHERTEXT,
    UNWRAP_REASON_TAMPERED_HEADER,
    UNWRAP_REASON_WRONG_RECIPIENT_KEY,
    EciesSealedPoeError,
)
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
from .wrap import ZERO_NONCE_12, assert_unique_slot_kem_material

_ZERO_32: Final[bytes] = b"\x00" * 32


# Unified recipient key bundle. A caller holds BOTH the X25519 private-key chain
# (current + archived, for the classical KEM and rotation history) AND the X-Wing
# secret seed(s) (for the hybrid KEM), without knowing which KEM a given record
# was sealed under. They pass the whole bundle; opening and trial decryption
# select the correct secret list from ``envelope.kem``:
#
#   • kem == "x25519"          → x25519_private_keys
#   • kem == "mlkem768x25519"  → mlkem768x25519_secret_seeds
#
# Both lists are ordered newest-first (the caller's responsibility: the outer
# trial-decrypt loop scans them in order). A list MAY be empty when the recipient
# holds no key for that KEM (e.g. archived-only X25519 identities predate the
# hybrid KEM, so their hybrid-seed list is empty); a bundle whose selected list
# is empty unwraps to a clean no-match (WRONG_RECIPIENT_KEY) without touching any
# KEM primitive. It is NOT a programmer error, unlike an empty flat
# ``recipient_secret_keys`` sequence.
@dataclass(frozen=True, repr=False)
class RecipientKeyBundle:
    x25519_private_keys: Sequence[bytes]
    mlkem768x25519_secret_seeds: Sequence[bytes]

    def __repr__(self) -> str:
        # The recipient private keys / decapsulation seeds are secret: a repr in
        # a log line, error chain, or traceback must never surface them, so show
        # only their counts behind a redaction placeholder.
        return (
            f"RecipientKeyBundle(x25519_private_keys="
            f"<redacted; {len(self.x25519_private_keys)} key(s)>, "
            f"mlkem768x25519_secret_seeds="
            f"<redacted; {len(self.mlkem768x25519_secret_seeds)} seed(s)>)"
        )


def _select_bundle_secrets(envelope: SealedEnvelope, bundle: RecipientKeyBundle) -> Sequence[bytes]:
    return (
        bundle.x25519_private_keys
        if envelope.kem == KEM_X25519
        else bundle.mlkem768x25519_secret_seeds
    )


@dataclass(frozen=True, repr=False)
class UnwrapResult:
    matched: bool
    plaintext: bytes | None
    reason: str | None

    def __repr__(self) -> str:
        # The recovered plaintext is secret: show only its byte length behind a
        # redaction placeholder so a repr never surfaces decrypted content. The
        # matched flag and the no-match reason discriminator are non-secret.
        plaintext = (
            f"<redacted; {len(self.plaintext)} byte(s)>" if self.plaintext is not None else "None"
        )
        return (
            f"UnwrapResult(matched={self.matched!r}, plaintext={plaintext}, reason={self.reason!r})"
        )


# Trial-decrypt-only result discriminator: either a slot was accepted under the
# per-slot fold (kem_ok AND wrap_open_ok AND mac_ok) or nothing was: there is
# deliberately no finer-grained outcome, so a non-recipient cannot learn why a
# record is not theirs.
TRIAL_DECRYPT_KIND_MATCH: Final[str] = "match"
TRIAL_DECRYPT_KIND_NO_MATCH: Final[str] = "no_match"


@dataclass(frozen=True, repr=False)
class TrialDecryptOnlyResult:
    kind: str
    slot_idx: int | None
    cek: bytes | None

    def __repr__(self) -> str:
        # The recovered content-encryption key is secret: show only a redaction
        # placeholder. The match kind and accepted-slot index are non-secret.
        return (
            f"TrialDecryptOnlyResult(kind={self.kind!r}, "
            f"slot_idx={self.slot_idx!r}, cek=<redacted>)"
        )


# Per-private-key scan over the full slot array with the slot-set MAC folded
# into per-slot acceptance.
@dataclass(frozen=True)
class _SlotScanResult:
    found: bool
    cek: bytes
    slot_idx: int
    # A slot's wrap AEAD opened under this key (regardless of the MAC outcome).
    # Distinguishes the internal TAMPERED_HEADER diagnostic (something opened
    # but nothing reproduced slots_mac) from WRONG_RECIPIENT_KEY (nothing
    # opened at all).
    any_wrap_opened: bool
    # Two accepted slots recovered different CEKs: the multi-key commitment
    # collision the slot-set MAC assumption rules out. Fail closed.
    cek_conflict: bool


# The trial-decrypt loop body for one private key. A slot is accepted only when
# `kem_ok AND wrap_open_ok AND mac_ok`, the per-slot fold. This makes a forged
# shadow slot (one that wrap-opens under the recipient's key with an
# attacker-chosen CEK) inert: its CEK does not reproduce slots_mac, the slot is
# skipped exactly like a non-matching one, and an honest slot anywhere later in
# the array still wins.
#
# The loop visits EVERY slot, with no early break, so a network-level observer
# cannot infer which slot index matched, and every slot pays the same KEM +
# HKDF + AEAD + MAC work: an invalid X25519 ECDH (small-order epk, all-zero
# shared secret) derives a dummy KEK from a zero IKM and still attempts the
# wrap-open and the MAC, with `kem_ok = 0` folded into the acceptance bit so
# such a slot can never be accepted regardless of the wrap or MAC outcome.
#
# The running selection state folds branchlessly: 0|1 bits combine with `&`/`|`
# (never a short-circuit) and the selected CEK / index update through byte and
# word masks on every slot, so no source-level control flow keys on which slot
# matched. CPython offers no hardware constant-time guarantee, so this is the
# best-effort selection discipline, not a timing proof.
def _scan_slots(
    envelope: SealedEnvelope,
    recipient_secret_key: bytes,
    slots_hash: bytes,
    _slots_attempted_out: list[int] | None,
) -> _SlotScanResult:
    if envelope.kem == KEM_X25519:
        pub_r_local = x25519_public_key(recipient_secret_key)
    else:
        # The recipient's own X-Wing public key, recomputed once from the seed,
        # is the `pub_R` term the producer bound into every slot's KEK salt.
        pub_r_local, _seed = xwing_keygen(recipient_secret_key)

    found = 0
    cek_conflict = 0
    any_wrap_opened = 0
    selected_cek: bytes = _ZERO_32
    selected_idx = -1

    for i, slot in enumerate(envelope.slots):
        if _slots_attempted_out is not None:
            if not _slots_attempted_out:
                _slots_attempted_out.append(i + 1)
            else:
                _slots_attempted_out[0] = i + 1

        if envelope.kem == KEM_X25519:
            epk = slot.epk if slot.epk is not None else b""
            kek_salt = x25519_kek_salt(envelope.nonce, epk, pub_r_local)
            ad_wrap = CARDANO_POE_HKDF_INFO_KEK
            try:
                shared = x25519_ecdh(recipient_secret_key, epk)
                kem_ok = 1
                kek = hkdf_sha256(ikm=shared, salt=kek_salt, info=ad_wrap, length=32)
            except X25519LowOrderPointError:
                # RFC 7748 §6.1 all-zero shared secret: kem_ok = 0. Derive a
                # dummy KEK from a zero IKM (same salt/info, same HKDF work)
                # and fall through to the same wrap-open + MAC, so the failed
                # slot costs the same as a live one and is never accepted.
                kem_ok = 0
                kek = hkdf_sha256(ikm=_ZERO_32, salt=kek_salt, info=ad_wrap, length=32)
        else:
            enc_ct = slot.kem_ct if slot.kem_ct is not None else b""
            # X-Wing decapsulation is a total function of the wire bytes: ML-KEM
            # rejects implicitly and a small-order X25519 half contributes an
            # all-zero secret, so a garbage kem_ct of valid length simply
            # derives a KEK that fails the wrap tag.
            shared = xwing_decapsulate(recipient_secret_key, enc_ct)
            kem_ok = 1
            ad_wrap = CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519
            kek = hkdf_sha256(
                ikm=shared,
                salt=xwing_kek_salt(envelope.nonce, enc_ct, pub_r_local),
                info=ad_wrap,
                length=32,
            )

        # Atomic wrap open: on tag failure no plaintext is released and the
        # candidate CEK is a fixed dummy independent of the failed ciphertext.
        try:
            candidate_cek = chacha20_poly1305_decrypt(kek, ZERO_NONCE_12, ad_wrap, slot.wrap)
            open_ok = 1
        except AeadVerificationError:
            candidate_cek = _ZERO_32
            open_ok = 0

        # The MAC is recomputed for every slot (matching and non-matching
        # slots pay identical HKDF + HMAC work), always over the same 32-byte
        # slots_hash.
        mac_ok = int(compare_ct(slots_mac_from_hash(candidate_cek, slots_hash), envelope.slots_mac))

        # Mask fold:
        #   ok           = kem_ok AND open_ok AND mac_ok
        #   first        = ok AND NOT found
        #   cek_conflict = cek_conflict OR (ok AND found AND NOT eq(cand, sel))
        #   selected     = select(first, candidate, selected)
        #   found        = found OR ok
        # The candidate-vs-selected comparison runs unconditionally; its
        # conflict contribution is masked off unless both slots were accepted.
        ok = kem_ok & open_ok & mac_ok
        any_wrap_opened |= kem_ok & open_ok
        first = ok & (found ^ 1)
        neq = int(compare_ct(candidate_cek, selected_cek)) ^ 1
        cek_conflict |= ok & found & neq
        byte_mask = (-first) & 0xFF
        inv_byte_mask = byte_mask ^ 0xFF
        selected_cek = bytes(
            (c & byte_mask) | (s & inv_byte_mask)
            for c, s in zip(candidate_cek, selected_cek, strict=True)
        )
        selected_idx = (i & -first) | (selected_idx & ~(-first))
        found |= ok

    return _SlotScanResult(
        found=bool(found),
        cek=selected_cek,
        slot_idx=selected_idx,
        any_wrap_opened=bool(any_wrap_opened),
        cek_conflict=bool(cek_conflict),
    )


# Partitioning-oracle defence: every identifier and every wire length is
# validated before any KEM/AEAD primitive is invoked, so a malformed record
# cannot probe per-slot failure ordering. The order below is pinned by the
# shared vectors (an envelope with two faults reports the earlier one, in
# every implementation): scheme, aead, kem, nonce, slots present, slot count,
# total size, per-slot lengths, duplicate KEM material, slots_mac.
def _assert_envelope_structure(envelope: SealedEnvelope) -> None:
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
    if envelope.kem not in (KEM_X25519, KEM_MLKEM768X25519):
        raise EciesSealedPoeError(
            EciesSealedPoeError.UNSUPPORTED_KEM_ALG,
            f"envelope.kem={envelope.kem!r} unsupported (expected 'x25519' or 'mlkem768x25519')",
        )
    if len(envelope.nonce) != NONCE_LENGTH:
        raise EciesSealedPoeError(
            EciesSealedPoeError.NONCE_LENGTH_MISMATCH,
            f"envelope.nonce MUST be exactly {NONCE_LENGTH} bytes, got {len(envelope.nonce)}",
        )
    n = len(envelope.slots)
    if n < 1:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_SLOTS_EMPTY,
            f"envelope.slots length={n} must be >= 1",
        )
    # Resource bounds, checked before the per-slot loop below so a malformed
    # record cannot drive unbounded per-slot work: first the slot count, then
    # the size of the whole envelope as the record carries it.
    if n > MAX_SLOTS:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_SLOTS_TOO_MANY,
            f"envelope.slots length={n} exceeds MAX_SLOTS={MAX_SLOTS}",
        )
    envelope_bytes = sealed_envelope_encoded_length(envelope)
    if envelope_bytes > MAX_DECODED_ENVELOPE_BYTES:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_ENVELOPE_TOO_LARGE,
            f"envelope is {envelope_bytes} bytes; the bound is "
            f"MAX_DECODED_ENVELOPE_BYTES={MAX_DECODED_ENVELOPE_BYTES}",
        )

    # Per-slot lengths, KEM-driven. ALL slots are validated here, before any
    # decapsulation, so the trial-decrypt loop never observes a malformed slot.
    kem_field = kem_material_field(envelope.kem)
    kem_field_length = (
        X25519_PUBLIC_KEY_LENGTH if envelope.kem == KEM_X25519 else MLKEM768X25519_ENC_LENGTH
    )
    length_code = (
        EciesSealedPoeError.KEM_EPK_LENGTH_MISMATCH
        if envelope.kem == KEM_X25519
        else EciesSealedPoeError.KEM_CT_LENGTH_MISMATCH
    )
    for i, slot in enumerate(envelope.slots):
        material = kem_material(slot, envelope.kem)
        if len(material) != kem_field_length:
            raise EciesSealedPoeError(
                length_code,
                f"envelope.slots[{i}].{kem_field} MUST be exactly {kem_field_length} bytes, "
                f"got {len(material)}",
            )
        if len(slot.wrap) != WRAP_LENGTH:
            raise EciesSealedPoeError(
                EciesSealedPoeError.WRAP_LENGTH_MISMATCH,
                f"envelope.slots[{i}].wrap MUST be exactly {WRAP_LENGTH} bytes, "
                f"got {len(slot.wrap)}",
            )

    assert_unique_slot_kem_material(envelope.slots, envelope.kem)

    if len(envelope.slots_mac) != SLOTS_MAC_LENGTH:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_SLOTS_MAC_INVALID_LENGTH,
            f"envelope.slots_mac MUST be exactly {SLOTS_MAC_LENGTH} bytes, "
            f"got {len(envelope.slots_mac)}",
        )


# The shape of the call, checked before anything is read from the record: a
# call that names no key form, or two, or an empty flat list, is a mistake of
# the caller and is reported as one whatever record accompanies it. (An empty
# list inside a bundle is not: the holder simply has no key of that KEM.)
def _assert_one_key_form(
    recipient_secret_key: bytes | None,
    recipient_secret_keys: Sequence[bytes] | None,
    recipient_key_bundle: RecipientKeyBundle | None,
) -> None:
    supplied = sum(
        form is not None
        for form in (recipient_secret_key, recipient_secret_keys, recipient_key_bundle)
    )
    if supplied != 1:
        raise EciesSealedPoeError(
            EciesSealedPoeError.INVALID_RECIPIENT_KEY,
            "exactly one of recipient_secret_key / recipient_secret_keys / "
            "recipient_key_bundle MUST be supplied",
        )
    if recipient_secret_keys is not None and len(recipient_secret_keys) == 0:
        raise EciesSealedPoeError(
            EciesSealedPoeError.INVALID_RECIPIENT_KEY,
            "recipient_secret_keys MUST be a non-empty sequence, got length=0",
        )


# The secret keys to try against a structurally sound envelope, each checked
# for its length. Both KEMs take a 32-byte secret (an X25519 scalar, or the
# X-Wing seed).
def _secret_keys_for(
    envelope: SealedEnvelope,
    recipient_secret_key: bytes | None,
    recipient_secret_keys: Sequence[bytes] | None,
    recipient_key_bundle: RecipientKeyBundle | None,
) -> Sequence[bytes]:
    if recipient_key_bundle is not None:
        secret_keys = _select_bundle_secrets(envelope, recipient_key_bundle)
    elif recipient_secret_keys is not None:
        secret_keys = recipient_secret_keys
    else:
        secret_keys = [recipient_secret_key] if recipient_secret_key is not None else []
    for i, key in enumerate(secret_keys):
        if not isinstance(key, (bytes, bytearray)) or len(key) != RECIPIENT_SECRET_KEY_LENGTH:
            raise EciesSealedPoeError(
                EciesSealedPoeError.INVALID_RECIPIENT_KEY,
                f"recipient secret key {i} MUST be exactly {RECIPIENT_SECRET_KEY_LENGTH} bytes",
                index=i,
            )
    return secret_keys


@dataclass(frozen=True)
class PreparedOpen:
    """An open whose call and envelope have been judged: the keys to try and the
    transcript hash every slot's MAC is checked over."""

    secret_keys: Sequence[bytes]
    slots_hash: bytes


def prepare_open(
    *,
    envelope: SealedEnvelope,
    hashes: Mapping[str, bytes],
    recipient_secret_key: bytes | None,
    recipient_secret_keys: Sequence[bytes] | None,
    recipient_key_bundle: RecipientKeyBundle | None,
) -> PreparedOpen:
    """Every check an open makes before key work, in the pinned order: the shape
    of the call, the hash claim, the envelope, then the length of each secret
    key."""
    _assert_one_key_form(recipient_secret_key, recipient_secret_keys, recipient_key_bundle)
    hashes_hash = item_hashes_hash(hashes)
    _assert_envelope_structure(envelope)
    secret_keys = _secret_keys_for(
        envelope, recipient_secret_key, recipient_secret_keys, recipient_key_bundle
    )
    # hashes_hash, the transcript, and slots_hash are computed once, before the
    # loop, and held constant across it: the per-slot MAC check re-keys HMAC
    # from each candidate CEK but always over the same 32-byte slots_hash.
    return PreparedOpen(
        secret_keys=secret_keys,
        slots_hash=compute_slots_hash(envelope.nonce, envelope.slots, envelope.kem, hashes_hash),
    )


@dataclass(frozen=True)
class KeysScan:
    """What trying every key against every slot found. ``reason`` names why
    nothing was accepted; it is ``None`` exactly when ``cek`` is set."""

    cek: bytes | None
    slot_idx: int | None
    reason: str | None


def scan_keys(
    envelope: SealedEnvelope,
    prepared: PreparedOpen,
    *,
    count_per_key: bool,
    _slots_attempted_out: list[int] | None,
    _privs_attempted_out: list[int] | None,
) -> KeysScan:
    """Try the keys in order; the first that a slot accepts wins. A key list
    with no entry (a bundle without a key of the envelope's KEM) is a plain
    no-match that touches no KEM primitive.

    The two ``_…_attempted_out`` lists are test-only counters of the loops:
    the outer one holds the number of keys entered; the inner one holds the
    slots visited, one entry per key when ``count_per_key`` and a single
    overwritten entry otherwise.
    """
    any_wrap_opened = False
    for k, secret_key in enumerate(prepared.secret_keys):
        if _privs_attempted_out is not None:
            if not _privs_attempted_out:
                _privs_attempted_out.append(k + 1)
            else:
                _privs_attempted_out[0] = k + 1
        if count_per_key:
            inner_counter: list[int] | None = [] if _slots_attempted_out is not None else None
        else:
            inner_counter = _slots_attempted_out
        scan = _scan_slots(envelope, secret_key, prepared.slots_hash, inner_counter)
        if count_per_key and _slots_attempted_out is not None and inner_counter is not None:
            _slots_attempted_out.append(inner_counter[0] if inner_counter else 0)
        # A CEK conflict (two accepted slots recovering different CEKs under one
        # key) is anomalous for the whole record; fail closed regardless of
        # which slot would have won.
        if scan.cek_conflict:
            return KeysScan(cek=None, slot_idx=None, reason=UNWRAP_REASON_TAMPERED_HEADER)
        if scan.found:
            return KeysScan(cek=scan.cek, slot_idx=scan.slot_idx, reason=None)
        any_wrap_opened = any_wrap_opened or scan.any_wrap_opened
    # Something wrap-opened but nothing reproduced slots_mac: the header was
    # altered. Nothing opened at all: not a recipient.
    return KeysScan(
        cek=None,
        slot_idx=None,
        reason=(
            UNWRAP_REASON_TAMPERED_HEADER if any_wrap_opened else UNWRAP_REASON_WRONG_RECIPIENT_KEY
        ),
    )


def ecies_sealed_poe_unwrap(
    *,
    envelope: SealedEnvelope,
    ciphertext: bytes,
    hashes: Mapping[str, bytes],
    recipient_secret_key: bytes | None = None,
    recipient_secret_keys: Sequence[bytes] | None = None,
    recipient_key_bundle: RecipientKeyBundle | None = None,
    _slots_attempted_out: list[int] | None = None,
    _privs_attempted_out: list[int] | None = None,
) -> UnwrapResult:
    """Open a sealed item with the recipient's secret keys.

    ``hashes`` is the item's complete hashes map from the record: the slot-set
    MAC is recomputed against it, and the opened plaintext must be the one it
    names.

    Exactly one of three key forms is supplied:

    * ``recipient_secret_key``: one 32-byte secret of the envelope's KEM.
    * ``recipient_secret_keys``: a non-empty list of them, tried in order (the
      current key, then archived ones). The first key that a slot accepts wins.
    * ``recipient_key_bundle``: every secret the holder has, of both KEMs; the
      list for ``envelope.kem`` is tried. No key of that KEM is a plain
      no-match.

    Returns a result whose ``matched`` is true with the ``plaintext``, or false
    with a ``reason`` and no plaintext:

    * ``WRONG_RECIPIENT_KEY``: no slot opens under any supplied key.
    * ``TAMPERED_HEADER``: a slot opens, but the header does not hold together.
    * ``TAMPERED_CIPHERTEXT``: the ciphertext is cut, altered or extended.
    * ``CONTENT_HASH_MISMATCH``: everything authenticated, and the plaintext is
      not the one ``hashes`` names (the sender sealed something else).

    The reasons are diagnostics for the key holder. A service answering callers
    it does not trust gives one generic failure for all of them.

    Raises :class:`EciesSealedPoeError`, in this order and before any key work:
    the shape of the call (``INVALID_RECIPIENT_KEY``), the hash claim, then the
    envelope (scheme, aead, kem, nonce, slots present, slot count, envelope
    size, per-slot lengths in slot order, duplicate KEM material,
    ``slots_mac``), then the length of each secret key
    (``INVALID_RECIPIENT_KEY`` with its ``index``).
    """
    prepared = prepare_open(
        envelope=envelope,
        hashes=hashes,
        recipient_secret_key=recipient_secret_key,
        recipient_secret_keys=recipient_secret_keys,
        recipient_key_bundle=recipient_key_bundle,
    )
    scan = scan_keys(
        envelope,
        prepared,
        count_per_key=recipient_secret_key is None,
        _slots_attempted_out=_slots_attempted_out,
        _privs_attempted_out=_privs_attempted_out,
    )
    if scan.cek is None:
        return UnwrapResult(matched=False, plaintext=None, reason=scan.reason)

    # Content opens under a payload_key derived from the accepted CEK, in the
    # segmented STREAM format; every chunk tag is verified before its plaintext
    # is released, and any layout violation fails the whole open.
    try:
        plaintext = stream_open(slots_payload_key(scan.cek, envelope.nonce), ciphertext)
    except StreamTamperedError:
        return UnwrapResult(matched=False, plaintext=None, reason=UNWRAP_REASON_TAMPERED_CIPHERTEXT)
    # Authentic bytes are not yet the content the record names: whoever holds
    # the content key could have sealed anything under it.
    if not content_matches_hashes(hashes, plaintext):
        return UnwrapResult(
            matched=False, plaintext=None, reason=UNWRAP_REASON_CONTENT_HASH_MISMATCH
        )
    return UnwrapResult(matched=True, plaintext=plaintext, reason=None)


def ecies_sealed_poe_trial_decrypt(
    *,
    envelope: SealedEnvelope,
    hashes: Mapping[str, bytes],
    recipient_secret_keys: Sequence[bytes] | None = None,
    recipient_key_bundle: RecipientKeyBundle | None = None,
    _slots_attempted_out: list[int] | None = None,
    _privs_attempted_out: list[int] | None = None,
) -> TrialDecryptOnlyResult:
    """Recover the content key and the slot index from the on-chain envelope
    alone, without the ciphertext. For feed scanners, which hold the envelope
    and fetch the ciphertext only for records that are theirs.

    Supply either ``recipient_secret_keys`` (a non-empty list) or
    ``recipient_key_bundle``; the checks and their order are those of
    :func:`ecies_sealed_poe_unwrap`.

    The result is deliberately binary, match or no match. Every per-slot
    distinction (KEM validity, wrap-open, MAC) is folded into the acceptance
    bit, so a forged or altered envelope is indistinguishable from "not mine".
    """
    prepared = prepare_open(
        envelope=envelope,
        hashes=hashes,
        recipient_secret_key=None,
        recipient_secret_keys=recipient_secret_keys,
        recipient_key_bundle=recipient_key_bundle,
    )
    scan = scan_keys(
        envelope,
        prepared,
        count_per_key=True,
        _slots_attempted_out=_slots_attempted_out,
        _privs_attempted_out=_privs_attempted_out,
    )
    if scan.cek is None:
        return TrialDecryptOnlyResult(kind=TRIAL_DECRYPT_KIND_NO_MATCH, slot_idx=None, cek=None)
    return TrialDecryptOnlyResult(
        kind=TRIAL_DECRYPT_KIND_MATCH, slot_idx=scan.slot_idx, cek=scan.cek
    )
