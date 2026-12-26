"""Label 309 v1 off-host signing helper — Python parity twin.

Wire-format invariants enforced by this module:
    - Sig_structure carries the 25-byte UTF-8 domain prefix
      `cardano-poe-record-sig-v1` with `external_aad = h''` (RFC 9052 §4.4).
    - COSE_Sign1 (RFC 9052 §4.2) has a detached payload: COSE_Sign1[2] =
      CBOR null. CIP-8 `hashed = true` mode places the literal text key
      `"hashed"` in the unprotected header.
    - Path-1 `kid-as-public-key` convention: 32-byte raw Ed25519 pubkey in
      protected header label 4; path-1 / path-2 are mutually exclusive on
      the wire.
    - `sigs[i].cose_sign1` is a SINGLE CBOR byte string (the whole-body
      transport chunking happens at the carriage layer, never per field).

Use cases (the four integration shapes this surface is intended for):
    1. AWS KMS `Sign` over the returned Sig_structure bytes — wrap KMS as
       `(bytes) -> bytes` (sync) or `Callable[[bytes], Awaitable[bytes]]` (async).
    2. Google Cloud HSM — same shape.
    3. YubiHSM — local hardware-backed signer.
    4. Air-gapped offline signer — transport Sig_structure bytes off-machine,
       transport the 64-byte signature back.

This module is PATH-1 ONLY. The CIP-30 wallet path (path-2) is handled
separately; adding `cose_key` here would violate path-1 / path-2 mutual
exclusion.

Hashed-mode (`prepare_sig_structure_hashed` / `assemble_cose_sign1_hashed`)
is DISCOURAGED for software off-host signers — use only for hardware
co-signers with screen / buffer constraints. The verifier substitutes
`Sig_structure[3]` with `Blake2b-224(to_sign)` before strict Ed25519
verification when it detects the unprotected `"hashed": True` flag.

Assembly checks the signature it is handed. The signature is made somewhere
this module cannot see (another process, a device, another machine), and a
record carrying a signature that does not verify is worthless once it is on
chain: the anchoring is paid for and cannot be undone. So a wrong key, a
signature over other bytes, or a corrupted transfer is refused here, before
the record can be published.

Privacy contract: the SDK never sees, stores, logs, or transmits any byte
string containing the integrator's Ed25519 private signing key. The
integrator's signer handles the seed; this module touches only the 32-byte
public key and the 64-byte signature (both public data).

TypeScript parity twin: the off-host signing helper in ``@cardanowall/sdk-ts``
(camelCase function names). Byte-identical outputs are enforced by the
shared `sign1-build.json` KAT corpus.
"""

from __future__ import annotations

import hashlib
from collections.abc import Set as AbstractSet
from typing import cast

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.cose_sign1 import (
    CARDANO_POE_SIG_DOMAIN_PREFIX,
    build_label309_sig_structure,
    encode_cose_sign1,
)
from cardanowall._crypto.sig import verify_ed25519
from cardanowall.poe_standard import (
    PoeRecord,
    SigEntry,
    encode_record_body_for_signing,
)

_ED25519_PUBLIC_KEY_LENGTH = 32
_ED25519_SIGNATURE_LENGTH = 64
_BLAKE2B_224_DIGEST_SIZE = 28


class OffHostSignError(Exception):
    """Raised when the off-host signing helper receives malformed input.

    `code` discriminator values:
        - "INVALID_PUBKEY_LENGTH" — `signer_pubkey` is not 32 bytes.
        - "INVALID_SIGNATURE_LENGTH" — `signature` is not 64 bytes.
        - "SIGNATURE_INVALID" — `signature` does not verify against
          `signer_pubkey` over the Sig_structure of the record.
    """

    INVALID_PUBKEY_LENGTH = "INVALID_PUBKEY_LENGTH"
    INVALID_SIGNATURE_LENGTH = "INVALID_SIGNATURE_LENGTH"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


def _encode_path1_protected_header(signer_pubkey: bytes) -> bytes:
    """Canonical-CBOR of `{1: -8, 4: <signer_pubkey>}` — always 38 bytes.

    Layout: `a2 01 27 04 58 20 || <32-byte pubkey>`.
    """
    protected_header: dict[int | str, object] = {1: -8, 4: signer_pubkey}
    return encode_canonical_cbor(cast(CanonicalCborValue, protected_header))


def _assert_signature_verifies(
    *, signer_pubkey: bytes, signature: bytes, sig_structure_bytes: bytes
) -> None:
    """The check both assemble functions make on the signature: its length,
    then the signature itself against the exact bytes the signer was asked to
    sign."""
    if len(signature) != _ED25519_SIGNATURE_LENGTH:
        raise OffHostSignError(
            OffHostSignError.INVALID_SIGNATURE_LENGTH,
            f"signature must be 64 bytes (Ed25519 raw signature), got {len(signature)}",
        )
    if not verify_ed25519(signer_pubkey, sig_structure_bytes, signature):
        raise OffHostSignError(
            OffHostSignError.SIGNATURE_INVALID,
            "signature does not verify against signer_pubkey over the Sig_structure of this record",
        )


def build_to_sign(
    record: PoeRecord,
    *,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> bytes:
    """Return `utf8("cardano-poe-record-sig-v1") || canonical_cbor(record_body_minus_sigs)`.

    First 25 bytes are the byte-pinned domain prefix; bytes 25.. are the
    canonical CBOR of the record body with `sigs` removed.

    `supported_critical_extensions` names the critical extensions this signer
    implements. A record that names any other in `crit` is refused with
    `InvalidRecordError`, as a verifier would refuse it. The other helpers of
    this module take the same option.
    """
    return CARDANO_POE_SIG_DOMAIN_PREFIX + encode_record_body_for_signing(
        record, supported_critical_extensions=supported_critical_extensions
    )


def prepare_sig_structure(
    *,
    record: PoeRecord,
    signer_pubkey: bytes,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> tuple[bytes, bytes]:
    """Return `(sig_structure_bytes, protected_header_bytes)`.

    `sig_structure_bytes` is the full canonical-CBOR `Sig_structure =
    [ "Signature1", protected_bytes, h'', to_sign ]` that the off-host signer
    feeds verbatim to Ed25519. `protected_header_bytes` is the canonical
    encoding of the path-1 protected header (always 38 bytes for
    `{1: -8, 4: <pub>}`).
    """
    if len(signer_pubkey) != _ED25519_PUBLIC_KEY_LENGTH:
        raise OffHostSignError(
            OffHostSignError.INVALID_PUBKEY_LENGTH,
            f"signer_pubkey must be 32 bytes (Ed25519 raw public key), got {len(signer_pubkey)}",
        )
    protected_header_bytes = _encode_path1_protected_header(signer_pubkey)
    record_body_cbor = encode_record_body_for_signing(
        record, supported_critical_extensions=supported_critical_extensions
    )
    sig_structure_bytes = build_label309_sig_structure(
        body_protected_bytes=protected_header_bytes,
        record_body_cbor=record_body_cbor,
    )
    return sig_structure_bytes, protected_header_bytes


def assemble_cose_sign1(
    *,
    record: PoeRecord,
    signer_pubkey: bytes,
    signature: bytes,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> tuple[bytes, SigEntry]:
    """Assemble the COSE_Sign1 and the `sigs[i]` entry.

    Returns `(cose_sign1_bytes, sig_entry)`. `sig_entry` is `{"cose_sign1":
    <single byte string>}` (path-1 only — no `cose_key` sidecar).

    Raises `OffHostSignError` with code `SIGNATURE_INVALID` when the signature
    does not verify over `prepare_sig_structure(...)` of the same record and
    key.
    """
    sig_structure_bytes, _ = prepare_sig_structure(
        record=record,
        signer_pubkey=signer_pubkey,
        supported_critical_extensions=supported_critical_extensions,
    )
    _assert_signature_verifies(
        signer_pubkey=signer_pubkey,
        signature=signature,
        sig_structure_bytes=sig_structure_bytes,
    )
    protected_header: dict[int | str, object] = {1: -8, 4: signer_pubkey}
    cose_sign1_bytes = encode_cose_sign1(
        protected_header=protected_header,
        unprotected_header={},
        payload=None,
        signature=signature,
    )
    sig_entry: SigEntry = cast(SigEntry, {"cose_sign1": cose_sign1_bytes})
    return cose_sign1_bytes, sig_entry


def prepare_sig_structure_hashed(
    *,
    record: PoeRecord,
    signer_pubkey: bytes,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Return `(sig_structure_bytes, protected_header_bytes, to_sign_hash_bytes)`.

    Substitutes `Sig_structure[3]` with `Blake2b-224(to_sign)`. The hash
    covers the ENTIRE `to_sign` payload (including the 25-byte domain
    prefix) — keeping the domain separator inside the hash boundary
    preserves cross-protocol replay protection even in hashed mode.

    DISCOURAGED for software off-host signers; use only for hardware
    co-signers with screen / buffer constraints.
    """
    if len(signer_pubkey) != _ED25519_PUBLIC_KEY_LENGTH:
        raise OffHostSignError(
            OffHostSignError.INVALID_PUBKEY_LENGTH,
            f"signer_pubkey must be 32 bytes (Ed25519 raw public key), got {len(signer_pubkey)}",
        )
    protected_header_bytes = _encode_path1_protected_header(signer_pubkey)
    record_body_cbor = encode_record_body_for_signing(
        record, supported_critical_extensions=supported_critical_extensions
    )
    # The structure comes from the builder the verifier checks against.
    sig_structure_bytes = build_label309_sig_structure(
        body_protected_bytes=protected_header_bytes,
        record_body_cbor=record_body_cbor,
        hashed=True,
    )
    to_sign_hash_bytes = hashlib.blake2b(
        CARDANO_POE_SIG_DOMAIN_PREFIX + record_body_cbor, digest_size=_BLAKE2B_224_DIGEST_SIZE
    ).digest()
    return sig_structure_bytes, protected_header_bytes, to_sign_hash_bytes


def assemble_cose_sign1_hashed(
    *,
    record: PoeRecord,
    signer_pubkey: bytes,
    signature: bytes,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> tuple[bytes, SigEntry]:
    """Assemble a hashed-mode COSE_Sign1.

    The unprotected header carries `"hashed": True`, signalling to the
    verifier that the Blake2b-224 substitution applies.

    Raises `OffHostSignError` with code `SIGNATURE_INVALID` when the signature
    does not verify over `prepare_sig_structure_hashed(...)` of the same
    record and key.
    """
    sig_structure_bytes, _, _ = prepare_sig_structure_hashed(
        record=record,
        signer_pubkey=signer_pubkey,
        supported_critical_extensions=supported_critical_extensions,
    )
    _assert_signature_verifies(
        signer_pubkey=signer_pubkey,
        signature=signature,
        sig_structure_bytes=sig_structure_bytes,
    )
    protected_header: dict[int | str, object] = {1: -8, 4: signer_pubkey}
    unprotected_header: dict[int | str, object] = {"hashed": True}
    cose_sign1_bytes = encode_cose_sign1(
        protected_header=protected_header,
        unprotected_header=unprotected_header,
        payload=None,
        signature=signature,
    )
    sig_entry: SigEntry = cast(SigEntry, {"cose_sign1": cose_sign1_bytes})
    return cose_sign1_bytes, sig_entry


__all__ = [
    "OffHostSignError",
    "assemble_cose_sign1",
    "assemble_cose_sign1_hashed",
    "build_to_sign",
    "prepare_sig_structure",
    "prepare_sig_structure_hashed",
]
