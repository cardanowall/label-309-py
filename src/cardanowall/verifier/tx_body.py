"""What a bound transaction body says about where and when it can be on chain.

Once the body is bound to the requested hash, these fields are as certain as
the hash itself, so they can contradict an explorer: a transaction of another
network is not the one this run looks for, and a block slot outside the
validity interval cannot be the slot of this transaction.
"""

from __future__ import annotations

from typing import Final, Literal

from cardanowall._crypto.cbor_walk import (
    CborHead,
    MalformedTxCborError,
    item_spans,
    map_entries,
    read_head,
    string_payload,
)

from .types import CardanoNetwork

_BODY_KEY_OUTPUTS: Final = 1
_BODY_KEY_INVALID_HEREAFTER: Final = 3
_BODY_KEY_INVALID_BEFORE: Final = 8
_BODY_KEY_NETWORK_ID: Final = 15

_MAINNET_ID: Final = 1

BodyNetwork = Literal["mainnet", "test"]


def _uint_keyed_fields(data: bytes, head: CborHead) -> dict[int, slice]:
    return {
        entry.key.argument: entry.value for entry in map_entries(data, head) if entry.key.mt == 0
    }


def _body_fields(tx_body: bytes) -> dict[int, slice]:
    head = read_head(tx_body, 0)
    return _uint_keyed_fields(tx_body, head) if head.mt == 5 else {}


def _uint_at(data: bytes, span: slice | None) -> int | None:
    if span is None:
        return None
    head = read_head(data, span.start)
    return head.argument if head.mt == 0 else None


# The address of an output: element 0 of the legacy array form, key 0 of the
# map form. ``None`` for anything else.
def _output_address(data: bytes, output: slice) -> bytes | None:
    head = read_head(data, output.start)
    address: slice | None = None
    if head.mt == 4:
        elements = item_spans(data, head)
        address = elements[0] if elements else None
    elif head.mt == 5:
        address = _uint_keyed_fields(data, head).get(0)
    if address is None or read_head(data, address.start).mt != 2:
        return None
    return string_payload(data, address.start)


def network_of_tx_body(tx_body: bytes) -> BodyNetwork | None:
    """The network a transaction body belongs to: its ``network_id`` (key 15)
    when it has one, else the network of its first output with a Shelley
    payment address (header types 0 to 7). ``None`` when the body names no
    network: one whose outputs are all Byron addresses proves nothing.

    A test network cannot be told from another test network.
    """
    try:
        fields = _body_fields(tx_body)
        network_id = _uint_at(tx_body, fields.get(_BODY_KEY_NETWORK_ID))
        if network_id is not None:
            return "mainnet" if network_id == _MAINNET_ID else "test"

        outputs = fields.get(_BODY_KEY_OUTPUTS)
        if outputs is None:
            return None
        head = read_head(tx_body, outputs.start)
        if head.mt != 4:
            return None
        for output in item_spans(tx_body, head):
            address = _output_address(tx_body, output)
            if address is None or len(address) == 0:
                continue
            header = address[0]
            if header >> 4 > 7:
                continue
            return "mainnet" if header & 0x0F == _MAINNET_ID else "test"
        return None
    except MalformedTxCborError:
        # A body this reader cannot walk names no network.
        return None


def is_on_network(body_network: BodyNetwork | None, cardano_network: CardanoNetwork) -> bool:
    """Whether a body of ``body_network`` can be a transaction of the network
    the run verifies."""
    return body_network is None or (body_network == "mainnet") == (cardano_network == "mainnet")


def other_network_message(body_network: BodyNetwork, cardano_network: CardanoNetwork) -> str:
    belongs_to = "mainnet" if body_network == "mainnet" else "a test network"
    return f"the transaction belongs to {belongs_to}, this run verifies cardano:{cardano_network}"


def slot_is_within_validity_interval(tx_body: bytes, slot: int) -> bool:
    """Whether a block at ``slot`` can hold this transaction: not before
    ``invalid before`` (key 8), and before ``invalid hereafter`` (key 3), each
    when present."""
    try:
        fields = _body_fields(tx_body)
        invalid_before = _uint_at(tx_body, fields.get(_BODY_KEY_INVALID_BEFORE))
        invalid_hereafter = _uint_at(tx_body, fields.get(_BODY_KEY_INVALID_HEREAFTER))
    except MalformedTxCborError:
        return True
    return (invalid_before is None or slot >= invalid_before) and (
        invalid_hereafter is None or slot < invalid_hereafter
    )


__all__ = [
    "BodyNetwork",
    "is_on_network",
    "network_of_tx_body",
    "other_network_message",
    "slot_is_within_validity_interval",
]
