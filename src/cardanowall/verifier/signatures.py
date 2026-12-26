"""Record signatures.

A record carries its signatures in ``sigs[]``, one detached COSE_Sign1 per
entry, over the canonical record body without ``sigs``. The signer's Ed25519
key reaches the verifier on one of two paths, which exclude each other on the
wire:

1. the protected header carries the 32-byte public key as ``kid``;
2. the entry carries the wallet's public key as a ``COSE_Key`` beside the
   signature (``cose_key``), and the protected header carries the wallet's
   29-byte stake address under ``"address"``. The address is recomputed from
   the key and from the network of the containing transaction, never from
   the network byte the record itself states.

Each entry is judged in this order, and the first finding decides:

* a ``cose_key`` that holds private key material is a compromised key,
  whatever algorithm the signature names (SIG_PRIVATE_KEY_LEAKED);
* an algorithm other than EdDSA (-8) or Ed25519 (-19) is not judged at all:
  the entry is ``unsupported``, and no key is looked for;
* the key must be found on one of the two paths (SIGNER_KEY_UNRESOLVED);
* the signature must verify, strictly (RFC 8032 section 5.1.7), over the
  protected header bytes exactly as the producer wrote them;
* on path 2 the address must be the one the key gives.

Signatures are optional. An entry this verifier cannot judge is reported once
as SIGNATURE_UNSUPPORTED (info) and takes nothing from the record; an entry
it can judge and finds wrong fails the record.
"""

from __future__ import annotations

import hashlib
from typing import Final, cast

from cardanowall._crypto.cbor import decode_canonical_cbor
from cardanowall._crypto.compare_ct import compare_ct
from cardanowall._crypto.cose_key import parse_cose_key_ed25519
from cardanowall._crypto.cose_sign1 import (
    CoseSign1Decoded,
    CoseVerifyError,
    cose_sign1_label309_verify,
    decode_cose_sign1,
)
from cardanowall.poe_standard import PoeRecord, SigEntry, encode_signed_record_body

# The one rule for what counts as private key material in a COSE_Key: the
# structural validator reports by it, and this verifier judges by it.
from cardanowall.poe_standard.validator import _private_key_label

from .issues import IssueSink
from .types import CardanoNetwork, SigFailureReason, SignerType, VerifyRecordSignature

# The wallet path binds to stake (reward) addresses only: one header byte for
# the network (mainnet 0xe1, every test network 0xe0), then the Blake2b-224
# hash of the stake verification key.
_CARDANO_MAINNET_STAKE_NETWORK_BYTE: Final = 0xE1
_CARDANO_PREPROD_STAKE_NETWORK_BYTE: Final = 0xE0
_CARDANO_STAKE_ADDRESS_LENGTH: Final = 29
_ED25519_PUBLIC_KEY_LENGTH: Final = 32
_BLAKE2B_224_LENGTH: Final = 28

_EDDSA_ALGORITHMS: Final = (-8, -19)


def verify_record_signatures(
    *, record: PoeRecord, cardano_network: CardanoNetwork, issues: IssueSink
) -> tuple[VerifyRecordSignature, ...]:
    """Judge every ``sigs[]`` entry of a validated record and report what
    was found."""
    record_body_cbor = encode_signed_record_body(record)
    results: list[VerifyRecordSignature] = []
    for i, entry in enumerate(record.get("sigs") or ()):
        result = _verify_one_sig(i, entry, record_body_cbor, cardano_network)
        if result.reason == "SIG_PRIVATE_KEY_LEAKED":
            # The structural validator reports the same fact at the same place.
            issues.add_once(
                "SIG_PRIVATE_KEY_LEAKED",
                ("sigs", i, "cose_key"),
                "the cose_key of the entry holds private key material: the key is "
                "compromised, and its signature proves nothing",
            )
        elif result.verdict in ("invalid", "unresolved"):
            issues.add(
                result.reason or "SIGNATURE_INVALID",
                ("sigs", i),
                _signature_failure_message(result.reason),
            )
        elif result.verdict == "unsupported":
            # Once per entry: the structural validator says the same about an
            # algorithm outside the registry.
            issues.add_once(
                "SIGNATURE_UNSUPPORTED",
                ("sigs", i),
                "the signature algorithm of the entry is not one this verifier checks; "
                "the entry is unsupported, not invalid",
            )
        results.append(result)
    return tuple(results)


def _signature_failure_message(reason: SigFailureReason | None) -> str:
    if reason == "MALFORMED_SIG_COSE_SIGN1":
        return "the cose_sign1 of the entry is not a detached COSE_Sign1 that can be verified"
    if reason == "SIGNER_KEY_UNRESOLVED":
        return "neither the protected kid nor a cose_key gives a 32-byte Ed25519 public key"
    if reason == "WALLET_ADDRESS_MISMATCH":
        return (
            "the address in the protected header is not the stake address of the key "
            "on this network"
        )
    return "the signature does not verify under the key of the entry"


def _holds_private_key(cose_key: bytes) -> bool:
    try:
        key = decode_canonical_cbor(cose_key)
    except Exception:
        # Bytes that are no CBOR hold no key at all.
        return False
    return (
        isinstance(key, dict) and _private_key_label(cast("dict[object, object]", key)) is not None
    )


def _verify_one_sig(
    index: int, entry: SigEntry, record_body_cbor: bytes, cardano_network: CardanoNetwork
) -> VerifyRecordSignature:
    cose_key = entry.get("cose_key")
    if cose_key is not None and _holds_private_key(cose_key):
        return VerifyRecordSignature(
            index=index, verdict="invalid", reason="SIG_PRIVATE_KEY_LEAKED"
        )

    cose_bytes = entry["cose_sign1"]
    try:
        cose = decode_cose_sign1(cose_bytes)
    except CoseVerifyError:
        return VerifyRecordSignature(
            index=index, verdict="invalid", reason="MALFORMED_SIG_COSE_SIGN1"
        )

    # An algorithm this verifier does not check says nothing about the entry,
    # and nothing about its key either: no key is looked for.
    alg = cose["protected_header"].get(1)
    if isinstance(alg, bool) or alg not in _EDDSA_ALGORITHMS:
        return VerifyRecordSignature(
            index=index, verdict="unsupported", reason="SIGNATURE_UNSUPPORTED"
        )

    resolved = _resolve_signer_key(cose, entry)
    if resolved is None:
        return VerifyRecordSignature(
            index=index, verdict="unresolved", reason="SIGNER_KEY_UNRESOLVED"
        )
    pub, signer_type = resolved
    signer_pub = pub.hex()

    verified = cose_sign1_label309_verify(
        message=cose_bytes,
        detached_record_body_cbor=record_body_cbor,
        expected_signer_key=pub,
    )
    if not verified["ok"]:
        reason = _map_verify_error(verified["error"]["code"])
        return VerifyRecordSignature(
            index=index,
            verdict="unsupported" if reason == "SIGNATURE_UNSUPPORTED" else "invalid",
            signer_pub=signer_pub,
            signer_type=signer_type,
            reason=reason,
        )

    # The signature alone proves that the key signed the record. That the key
    # belongs to the address the wallet states is a second claim.
    if signer_type == "wallet-inline-key" and not _wallet_address_is_of_key(
        cose, pub, cardano_network
    ):
        return VerifyRecordSignature(
            index=index,
            verdict="invalid",
            signer_pub=signer_pub,
            signer_type=signer_type,
            reason="WALLET_ADDRESS_MISMATCH",
        )
    return VerifyRecordSignature(
        index=index, verdict="valid", signer_pub=signer_pub, signer_type=signer_type
    )


def _resolve_signer_key(cose: CoseSign1Decoded, entry: SigEntry) -> tuple[bytes, SignerType] | None:
    # Path 1: the ``kid`` of the protected header is the 32-byte public key.
    # A ``kid`` in the unprotected header is never read: nothing signs it, so
    # anyone could have rewritten it.
    protected_kid = cose["protected_header"].get(4)
    cose_key = entry.get("cose_key")
    if (
        isinstance(protected_kid, bytes)
        and len(protected_kid) == _ED25519_PUBLIC_KEY_LENGTH
        and cose_key is None
    ):
        return protected_kid, "in-signature-kid"
    # Path 2: the entry carries the wallet's public key as a COSE_Key. The
    # parser refuses a key that names an algorithm other than EdDSA.
    if cose_key is not None:
        pub = parse_cose_key_ed25519(cose_key)
        if pub is not None and len(pub) == _ED25519_PUBLIC_KEY_LENGTH:
            return pub, "wallet-inline-key"
    return None


def _map_verify_error(code: str) -> SigFailureReason:
    if code in ("MALFORMED_SIG_COSE", "MALFORMED_SIG_COSE_SIGN1"):
        return "MALFORMED_SIG_COSE_SIGN1"
    if code == CoseVerifyError.UNSUPPORTED_SIG_ALG:
        return "SIGNATURE_UNSUPPORTED"
    if code == CoseVerifyError.KID_UNRESOLVED:
        return "SIGNER_KEY_UNRESOLVED"
    return "SIGNATURE_INVALID"


# Whether the ``address`` of the protected header is the stake address the
# key gives on this network. Any other kind of address (base, enterprise,
# pointer) is not 29 bytes of this form and fails the comparison.
def _wallet_address_is_of_key(
    cose: CoseSign1Decoded, pub: bytes, cardano_network: CardanoNetwork
) -> bool:
    network_byte = (
        _CARDANO_PREPROD_STAKE_NETWORK_BYTE
        if cardano_network == "preprod"
        else _CARDANO_MAINNET_STAKE_NETWORK_BYTE
    )
    raw_address = cose["protected_header"].get("address")
    # A wallet signature without an address claims nothing to bind.
    if not isinstance(raw_address, bytes) or len(raw_address) != _CARDANO_STAKE_ADDRESS_LENGTH:
        return False
    stake_key_hash = hashlib.blake2b(pub, digest_size=_BLAKE2B_224_LENGTH).digest()
    return compare_ct(bytes([network_byte]) + stake_key_hash, raw_address)


__all__ = ["verify_record_signatures"]
