"""Transaction-level decode for the Label 309 verifier.

This module surfaces the Cardano TRANSACTION that carried a PoE record: which
wallet vkey(s) signed it, the fee, the outputs, and the co-published metadata
labels. It answers "who authorised and paid for this anchoring" — distinct from
the record-level COSE authorship signatures handled in `signatures.py`.

Unlike label-309 extraction, this decode is purely INFORMATIONAL: it is not fed
back into the structural validator, so it is not subject to the canonical-CBOR
byte-faithfulness concern that forces `cbor_walker` to slice rather than decode.
It slices all the same: only the fields reported here are read, so nothing else a
transaction holds, however deep or unusual, can hide them. The slices are
byte-faithful — `decode_tx_witnesses` verifies each signature against
`blake2b256(tx_body)`, which only equals the on-chain transaction hash when the
body bytes are exactly as produced.
"""

from __future__ import annotations

import hashlib

from cardanowall._crypto.cbor_walk import (
    CborHead,
    ensure_single_item,
    item_spans,
    map_entries,
    read_head,
    string_payload,
)
from cardanowall._crypto.hash import blake2b_256
from cardanowall._crypto.sig import verify_ed25519

from .types import VerifyTxOutput, VerifyTxSummary, VerifyTxWitness

_ED25519_PUBLIC_KEY_LENGTH = 32
_ED25519_SIGNATURE_LENGTH = 64

# Conway-era transaction body map keys (RFC-style integer keys).
_BODY_KEY_INPUTS = 0
_BODY_KEY_OUTPUTS = 1
_BODY_KEY_FEE = 2
_BODY_KEY_INVALID_HEREAFTER = 3  # ttl
_BODY_KEY_INVALID_BEFORE = 8  # validity_interval_start
_BODY_KEY_REQUIRED_SIGNERS = 14
_BODY_KEY_NETWORK_ID = 15

# Witness-set map keys. Key 0 is the vkey witness set; every other key
# (native scripts, bootstrap witnesses, Plutus v1/v2/v3) is counted as a
# "script/other" witness without being deep-decoded.
_WITNESS_KEY_VKEY = 0
_WITNESS_KEY_REDEEMERS = 5

# The CBOR tag that marks an array as a mathematical set.
_CARDANO_SET_TAG = 258

# The network ids the ledger defines: testnet and mainnet.
_NETWORK_IDS = (0, 1)

_BLAKE2B_224_DIGEST_LENGTH = 28


def _blake2b_224(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=_BLAKE2B_224_DIGEST_LENGTH).digest()


def _uint_keyed_fields(data: bytes, head: CborHead) -> dict[int, slice]:
    """The values of a map's unsigned-integer keys."""
    return {
        entry.key.argument: entry.value for entry in map_entries(data, head) if entry.key.mt == 0
    }


def _witness_set_fields(witness_set_bytes: bytes) -> dict[int, slice]:
    """The witness set's fields; none when the bytes are not a CBOR map."""
    ensure_single_item(witness_set_bytes)
    head = read_head(witness_set_bytes, 0)
    return _uint_keyed_fields(witness_set_bytes, head) if head.mt == 5 else {}


def _array_elements(data: bytes, span: slice | None) -> list[slice]:
    """The elements of the array in ``span``, none for any other value."""
    if span is None:
        return []
    head = read_head(data, span.start)
    return item_spans(data, head) if head.mt == 4 else []


def _set_elements(data: bytes, span: slice | None) -> list[slice]:
    """The elements of the set in ``span``, none for any other value. Since Conway
    a set may be a tagged array instead of a bare one; both carry the same elements."""
    if span is None:
        return []
    head = read_head(data, span.start)
    if head.mt == 6 and head.argument == _CARDANO_SET_TAG:
        return _array_elements(data, slice(head.payload_start, span.stop))
    return _array_elements(data, span)


def _byte_string(data: bytes, span: slice | None) -> bytes | None:
    """The byte string in ``span``, or ``None`` when another type is there."""
    if span is None or read_head(data, span.start).mt != 2:
        return None
    return string_payload(data, span.start)


def _uint(data: bytes, span: slice | None) -> int | None:
    """The unsigned integer in ``span``, or ``None`` when another type is there."""
    if span is None:
        return None
    head = read_head(data, span.start)
    return head.argument if head.mt == 0 else None


def decode_tx_witnesses(
    witness_set_bytes: bytes, tx_body_bytes: bytes
) -> tuple[VerifyTxWitness, ...]:
    """Decode the vkey witnesses and verify each signature against the tx body.

    Each Cardano vkey witness is `[vkey(32B), signature(64B)]`; the signed
    message is `blake2b256(tx_body)` (the transaction hash). A witness whose
    signature is malformed or does not verify is reported with
    `signature_valid=False` rather than dropped — the caller surfaces it
    informationally and never fails the record on it. A witness without a 32-byte
    vkey names nobody and is left out. Raises ``ValueError`` when the witness set
    is not one well-formed CBOR item.
    """
    vkey_witnesses = _witness_set_fields(witness_set_bytes).get(_WITNESS_KEY_VKEY)
    tx_hash = blake2b_256(tx_body_bytes)

    out: list[VerifyTxWitness] = []
    for witness in _set_elements(witness_set_bytes, vkey_witnesses):
        pair = _array_elements(witness_set_bytes, witness)
        vkey = _byte_string(witness_set_bytes, pair[0]) if len(pair) > 0 else None
        signature = _byte_string(witness_set_bytes, pair[1]) if len(pair) > 1 else None
        if (
            vkey is None
            or len(vkey) != _ED25519_PUBLIC_KEY_LENGTH
            or signature is None
            or len(signature) != _ED25519_SIGNATURE_LENGTH
        ):
            # A structurally malformed witness still describes an attempted
            # authorisation; surface what we can (when the vkey is a valid
            # pubkey) and mark the signature invalid.
            if vkey is not None and len(vkey) == _ED25519_PUBLIC_KEY_LENGTH:
                out.append(
                    VerifyTxWitness(
                        type="vkey",
                        vkey=vkey.hex(),
                        key_hash=_blake2b_224(vkey).hex(),
                        signature_valid=False,
                    )
                )
            continue
        try:
            signature_valid = verify_ed25519(vkey, tx_hash, signature)
        except Exception:
            signature_valid = False
        out.append(
            VerifyTxWitness(
                type="vkey",
                vkey=vkey.hex(),
                key_hash=_blake2b_224(vkey).hex(),
                signature_valid=signature_valid,
            )
        )
    return tuple(out)


def _count_script_witnesses(witness_set_bytes: bytes) -> int:
    """Count witness-set entries that are NOT vkey witnesses (native scripts,
    bootstrap witnesses, Plutus v1/v2/v3), summed as a single count."""
    count = 0
    for key, value in _witness_set_fields(witness_set_bytes).items():
        if key == _WITNESS_KEY_VKEY:
            continue
        if key == _WITNESS_KEY_REDEEMERS:
            count += _count_redeemers(witness_set_bytes, value)
        else:
            count += len(_set_elements(witness_set_bytes, value))
    return count


def _count_redeemers(witness_set_bytes: bytes, span: slice) -> int:
    """Redeemers are a map or a plain array, never a tagged set."""
    head = read_head(witness_set_bytes, span.start)
    if head.mt == 5:
        return len(map_entries(witness_set_bytes, head))
    return len(_array_elements(witness_set_bytes, span))


def decode_tx_summary(
    tx_body_bytes: bytes,
    witness_set_bytes: bytes,
    network: str,
) -> VerifyTxSummary:
    """Decode a transaction body into a JSON-safe summary.

    All lovelace amounts are serialised as DECIMAL STRINGS so they survive JSON
    round-trips exactly (Cardano coin values can exceed safe-integer range).
    """
    ensure_single_item(tx_body_bytes)
    head = read_head(tx_body_bytes, 0)
    if head.mt != 5:
        raise ValueError("MALFORMED_CBOR: tx body is not a CBOR map")
    body = _uint_keyed_fields(tx_body_bytes, head)

    outputs: list[VerifyTxOutput] = []
    total_output = 0
    for output in _array_elements(tx_body_bytes, body.get(_BODY_KEY_OUTPUTS)):
        address_bytes, lovelace = _read_output(tx_body_bytes, output)
        total_output += lovelace
        outputs.append(
            VerifyTxOutput(
                address=_encode_cardano_address(address_bytes, network),
                lovelace=str(lovelace),
            )
        )

    signers = (
        _byte_string(tx_body_bytes, signer)
        for signer in _set_elements(tx_body_bytes, body.get(_BODY_KEY_REQUIRED_SIGNERS))
    )
    required_signers = tuple(signer.hex() for signer in signers if signer is not None)

    network_id = _uint(tx_body_bytes, body.get(_BODY_KEY_NETWORK_ID))
    return VerifyTxSummary(
        fee_lovelace=str(_coin(tx_body_bytes, body.get(_BODY_KEY_FEE))),
        input_count=len(_set_elements(tx_body_bytes, body.get(_BODY_KEY_INPUTS))),
        output_count=len(outputs),
        outputs=tuple(outputs),
        total_output_lovelace=str(total_output),
        script_witness_count=_count_script_witnesses(witness_set_bytes),
        invalid_before=_uint(tx_body_bytes, body.get(_BODY_KEY_INVALID_BEFORE)),
        invalid_hereafter=_uint(tx_body_bytes, body.get(_BODY_KEY_INVALID_HEREAFTER)),
        required_signer_key_hashes=required_signers if len(required_signers) > 0 else None,
        network_id=network_id if network_id in _NETWORK_IDS else None,
    )


def _read_output(data: bytes, output: slice) -> tuple[bytes, int]:
    # A transaction output is EITHER a legacy array `[address, amount]` OR a map
    # `{0: address, 1: amount}` (post-Babbage). `amount` is either a bare coin
    # (uint) or a `[coin, multiasset]` pair — only the coin component matters.
    head = read_head(data, output.start)
    if head.mt == 4:
        fields = dict(enumerate(item_spans(data, head)))
    elif head.mt == 5:
        fields = _uint_keyed_fields(data, head)
    else:
        raise ValueError("MALFORMED_CBOR: tx output is neither a CBOR array nor a CBOR map")
    address = _byte_string(data, fields.get(0))
    if address is None:
        raise ValueError("MALFORMED_CBOR: tx output address is not a byte string")
    amount = fields.get(1)
    coin_with_assets = _array_elements(data, amount)
    return address, _coin(data, coin_with_assets[0] if coin_with_assets else amount)


def _coin(data: bytes, span: slice | None) -> int:
    value = _uint(data, span)
    if value is None:
        raise ValueError("MALFORMED_CBOR: expected a non-negative integer coin value")
    return value


# -----------------------------------------------------------------------------
# Cardano address bech32 encoding (BIP-173, the CIP-19 bech32 form).
# -----------------------------------------------------------------------------
#
# Implemented inline so the published SDK keeps a minimal dependency surface.
# The header byte's high nibble is the address type and its low nibble is the
# network id (0 = testnet, 1 = mainnet). Payment-address types 0-7 use the
# `addr` HRP; stake/reward types 14-15 use the `stake` HRP. The header's
# network nibble is authoritative for the `_test` suffix; the caller's
# `network` argument is the fallback when a header is ambiguous.

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _encode_cardano_address(address_bytes: bytes, network: str) -> str:
    if len(address_bytes) == 0:
        raise ValueError("MALFORMED_CBOR: empty address byte string")
    header = address_bytes[0]
    address_type = header >> 4
    network_nibble = header & 0x0F
    is_stake = address_type in (14, 15)
    # The header's network nibble is authoritative. Fall back to the caller's
    # network only when the nibble is not the canonical 0 / 1.
    if network_nibble == 0:
        is_testnet = True
    elif network_nibble == 1:
        is_testnet = False
    else:
        is_testnet = network == "preprod"
    base = "stake" if is_stake else "addr"
    hrp = f"{base}_test" if is_testnet else base
    return _bech32_encode(hrp, address_bytes)


def _bech32_polymod(values: list[int]) -> int:
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    out: list[int] = [ord(c) >> 5 for c in hrp]
    out.append(0)
    out.extend(ord(c) & 31 for c in hrp)
    return out


def _bech32_to_words(data: bytes) -> list[int]:
    # 8-bit -> 5-bit regrouping with zero-padding of the final group.
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << 5) - 1
    for value in data:
        # At most four bits are left over from the bytes before.
        acc = (acc & 0xF) << 8 | value
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & maxv)
    if bits > 0:
        out.append((acc << (5 - bits)) & maxv)
    return out


def _bech32_encode(hrp: str, data: bytes) -> str:
    words = _bech32_to_words(data)
    polymod_input = _bech32_hrp_expand(hrp) + words + [0, 0, 0, 0, 0, 0]
    polymod = _bech32_polymod(polymod_input) ^ 1
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    result = f"{hrp}1"
    for w in words + checksum:
        result += _BECH32_CHARSET[w]
    return result


__all__ = ["decode_tx_summary", "decode_tx_witnesses"]
