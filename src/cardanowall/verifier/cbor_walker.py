"""Position-aware CBOR walker for byte-faithful transaction slicing.

The verifier MUST fetch raw transaction CBOR and consume its components
VERBATIM (never via decode-then-re-encode). A re-encode pass would silently
launder a non-conformant on-chain record into a conformant one because a
decoder normalises non-canonical input (sorts map keys, collapses
indefinite-length encodings, …); the structural validator's canonical-CBOR
check only catches a violation if it sees the producer's original bytes — and
the transaction-reference integrity binding (blake2b-256 over the body and
auxiliary-data bytes) is meaningful only over the bytes exactly as fetched.

Indefinite-length strings, arrays, and maps are accepted: the ledger allows them in a
transaction, and common tooling emits them for Plutus data and long lists. The
definite-length rule belongs to the label-309 value alone, and
``reassemble_label_309_value`` enforces it there.
"""

from __future__ import annotations

from dataclasses import dataclass

from cardanowall._crypto.cbor_walk import (
    CborHead,
    MalformedTxCborError,
    ensure_single_item,
    item_spans,
    map_entries,
    read_head,
)

# CBOR tag 259 wraps the keyed-map auxiliary-data form (CIP-29 / Conway).
_CARDANO_AUX_DATA_TAG = 259
_POE_LABEL = 309
# Conway transaction-body key carrying the 32-byte auxiliary_data_hash.
_BODY_KEY_AUX_DATA_HASH = 7


@dataclass(frozen=True)
class TxComponents:
    """Byte-faithful components of a Cardano transaction.

    ``tx_body``, ``witness_set``, and ``auxiliary_data`` are EXACT on-chain
    byte slices: ``blake2b256(tx_body)`` equals the transaction id, and
    ``blake2b256(auxiliary_data)`` equals the body's ``auxiliary_data_hash``
    for a transaction that exists on chain. ``auxiliary_data`` is ``None``
    when the slot is CBOR null/undefined (or absent in a pre-Alonzo
    three-element transaction).
    """

    tx_body: bytes
    witness_set: bytes
    auxiliary_data: bytes | None


def slice_tx_components(tx_cbor: bytes) -> TxComponents:
    """The byte-faithful components of a transaction.

    Accepts the four-element post-Alonzo shape
    ``[body, witness_set, is_valid, auxiliary_data]`` and the three-element
    pre-Alonzo shape ``[body, witness_set, auxiliary_data]``. Raises
    ``MalformedTxCborError`` on structural violations.
    """
    ensure_single_item(tx_cbor)
    tx_head = read_head(tx_cbor, 0)
    if tx_head.mt != 4:
        raise MalformedTxCborError(f"tx CBOR is not a CBOR array (major type {tx_head.mt})")
    items = item_spans(tx_cbor, tx_head, at_most=4)
    if len(items) < 3:
        raise MalformedTxCborError(
            f"tx CBOR array has {len(items)} elements; expected 3 "
            "([body, witness_set, auxiliary_data]) or 4 "
            "([body, witness_set, is_valid, auxiliary_data])"
        )
    auxiliary_data = tx_cbor[items[-1]]
    # ``null`` and ``undefined`` both mean the transaction carries no auxiliary data.
    return TxComponents(
        tx_body=tx_cbor[items[0]],
        witness_set=tx_cbor[items[1]],
        auxiliary_data=None if auxiliary_data in (b"\xf6", b"\xf7") else auxiliary_data,
    )


def auxiliary_data_hash_from_tx_body(tx_body: bytes) -> bytes | None:
    """Slice the 32-byte ``auxiliary_data_hash`` (body key 7) out of a
    byte-faithful transaction-body slice; ``None`` when the body carries no
    such key. Raises ``MalformedTxCborError`` on structural violations."""
    body_head = read_head(tx_body, 0)
    if body_head.mt != 5:
        raise MalformedTxCborError(f"tx body is not a CBOR map (major type {body_head.mt})")
    for entry in map_entries(tx_body, body_head):
        if entry.key.mt == 0 and entry.key.argument == _BODY_KEY_AUX_DATA_HASH:
            value_head = read_head(tx_body, entry.value.start)
            if value_head.mt != 2 or value_head.indefinite:
                raise MalformedTxCborError(
                    "auxiliary_data_hash is not a definite-length byte string"
                )
            return tx_body[value_head.payload_start : entry.value.stop]
    return None


@dataclass(frozen=True)
class UnwrappedAuxiliaryData:
    """The label-309 value slice inside an auxiliary-data envelope.

    ``label_309`` is the raw CBOR bytes of the value under metadata label
    309 — the transport chunk array, byte-exact — or ``None`` when the
    well-formed auxiliary data simply carries no label-309 entry.
    ``metadata_labels`` is the ascending-sorted list of every metadata label
    in the envelope (empty when the envelope carries no metadata map).
    """

    label_309: bytes | None
    metadata_labels: tuple[int, ...]


def unwrap_auxiliary_data(aux_bytes: bytes) -> UnwrappedAuxiliaryData:
    """Unwrap auxiliary-data bytes down to the label-309 value slice.

    Accepts the three era envelope forms, dispatching purely on the top-level
    CBOR type and tag — NEVER on map-key inspection:

      - an untagged map is always the metadata map itself;
      - an untagged two-element array is ``[transaction_metadata,
        auxiliary_scripts]`` — the metadata map is element 0;
      - tag 259 is the keyed-map form — the metadata map sits under integer
        key 0 (a tag-259 map with no key 0 is well-formed auxiliary data that
        carries no metadata).

    Any other top-level shape, and any tag other than 259, raises
    ``MalformedTxCborError``. Key-sniffing heuristics are forbidden: a
    metadata map is keyed by integer labels, so treating a map that happens
    to contain a small-integer key as a keyed wrapper would silently
    mis-parse legitimate metadata.
    """
    ensure_single_item(aux_bytes)
    head = read_head(aux_bytes, 0)

    if head.mt == 6:
        if head.argument != _CARDANO_AUX_DATA_TAG:
            raise MalformedTxCborError(
                f"auxiliary_data carries CBOR tag {head.argument}; only tag "
                f"{_CARDANO_AUX_DATA_TAG} is an auxiliary-data envelope"
            )
        inner_pos = head.payload_start
        inner_head = read_head(aux_bytes, inner_pos)
        if inner_head.mt != 5:
            raise MalformedTxCborError(
                f"tag-259 auxiliary_data payload is not a CBOR map (major type {inner_head.mt})"
            )
        metadata_map_pos = _find_tag259_metadata_map(aux_bytes, inner_head)
        if metadata_map_pos is None:
            return UnwrappedAuxiliaryData(label_309=None, metadata_labels=())
        return _walk_metadata_map(aux_bytes, metadata_map_pos)

    if head.mt == 4:
        elements = len(item_spans(aux_bytes, head, at_most=2))
        if elements != 2:
            raise MalformedTxCborError(
                f"untagged auxiliary_data array has {elements} elements; the "
                "metadata-with-scripts form is exactly [transaction_metadata, auxiliary_scripts]"
            )
        first_head = read_head(aux_bytes, head.payload_start)
        if first_head.mt != 5:
            raise MalformedTxCborError(
                "metadata-with-scripts auxiliary_data element 0 is not a CBOR map "
                f"(major type {first_head.mt})"
            )
        return _walk_metadata_map(aux_bytes, head.payload_start)

    if head.mt == 5:
        # An untagged map IS the metadata map itself — never key-sniffed.
        return _walk_metadata_map(aux_bytes, 0)

    raise MalformedTxCborError(
        f"auxiliary_data has top-level major type {head.mt}; expected map, "
        "two-element array, or tag 259"
    )


def _find_tag259_metadata_map(aux_bytes: bytes, map_head: CborHead) -> int | None:
    found: int | None = None
    for entry in map_entries(aux_bytes, map_head):
        if entry.key.mt == 0 and entry.key.argument == 0:
            found = entry.value.start
    return found


def _walk_metadata_map(aux_bytes: bytes, map_pos: int) -> UnwrappedAuxiliaryData:
    meta_head = read_head(aux_bytes, map_pos)
    if meta_head.mt != 5:
        raise MalformedTxCborError(f"metadata is not a CBOR map (major type {meta_head.mt})")
    labels: list[int] = []
    label_309: bytes | None = None
    for entry in map_entries(aux_bytes, meta_head):
        if entry.key.mt != 0:
            raise MalformedTxCborError(
                f"metadata map key has major type {entry.key.mt}; metadata labels are "
                "unsigned integers"
            )
        labels.append(entry.key.argument)
        if entry.key.argument == _POE_LABEL:
            label_309 = aux_bytes[entry.value]
    labels.sort()
    return UnwrappedAuxiliaryData(label_309=label_309, metadata_labels=tuple(labels))


__all__ = [
    "MalformedTxCborError",
    "TxComponents",
    "UnwrappedAuxiliaryData",
    "auxiliary_data_hash_from_tx_body",
    "slice_tx_components",
    "unwrap_auxiliary_data",
]
