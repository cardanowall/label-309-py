"""Records, the transactions that carry them, and a scripted network, for
tests that drive the verifier through its public entry points."""

from __future__ import annotations

import base64
import inspect
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import permutations as _permutations
from typing import Any, TypeVar, cast

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.hash import blake2b_256, sha256
from cardanowall._crypto.sealed_poe import PassphraseEnvelope, SealedEnvelope
from cardanowall.fetch import FetchOutbound, FetchOutboundOptions, FetchOutboundResult
from cardanowall.poe_standard import PoeRecord, encode_poe_record
from cardanowall.verifier import VerifyReport, chunk_record_body

KOIOS = "https://api.koios.rest/api/v1"
ARWEAVE = "https://arweave.net"
IPFS = "https://ipfs.example"
AR_TXID = "A" * 43
AR_TXID_2 = "B" * 43

_T = TypeVar("_T")


def utf8(text: str) -> bytes:
    return text.encode("utf-8")


def seed(byte: int) -> bytes:
    return bytes([byte]) * 32


def raw_cid(content: bytes, alg: str = "sha2-256") -> str:
    """The raw-codec CIDv1 of ``content``: an address a verifier can check
    bytes against. Its multihash is SHA-256 unless BLAKE2b-256 is asked for."""
    multihash = (
        b"\x12\x20" + sha256(content)
        if alg == "sha2-256"
        else b"\xa0\xe4\x02\x20" + blake2b_256(content)
    )
    return "b" + base64.b32encode(b"\x01\x55" + multihash).decode("ascii").lower().rstrip("=")


@dataclass(frozen=True)
class CarriedTx:
    tx_hash: str
    tx_cbor: bytes


@dataclass(frozen=True)
class Carried(CarriedTx):
    record: PoeRecord
    metadata_cbor: bytes


def tx_carrying(record_body: bytes | None, *, network_id: int | None = None) -> CarriedTx:
    """A transaction whose bytes satisfy the binding to its hash: the body
    commits to the auxiliary data, and the hash is the Blake2b-256 of the
    body. With ``None`` it carries another label and no label 309."""
    aux: dict[Any, Any] = (
        {309: chunk_record_body(record_body)}
        if record_body is not None
        else {674: {"msg": ["hello"]}}
    )
    body: dict[Any, Any] = {
        0: [[bytes(32), 0]],
        1: [],
        2: 170000,
        7: blake2b_256(encode_canonical_cbor(cast("CanonicalCborValue", aux))),
    }
    if network_id is not None:
        body[15] = network_id
    tx_cbor = encode_canonical_cbor(cast("CanonicalCborValue", [body, {}, True, aux]))
    return CarriedTx(
        blake2b_256(encode_canonical_cbor(cast("CanonicalCborValue", body))).hex(), tx_cbor
    )


def carry(members: Mapping[str, object], *, network_id: int | None = None) -> Carried:
    """A record with the given members, and the transaction that carries it."""
    record = cast("PoeRecord", {"v": 1, **members})
    metadata_cbor = encode_poe_record(record)
    tx = tx_carrying(metadata_cbor, network_id=network_id)
    return Carried(tx.tx_hash, tx.tx_cbor, record, metadata_cbor)


Route = Callable[
    [str, FetchOutboundOptions],
    FetchOutboundResult | Awaitable[FetchOutboundResult] | None,
]


def answer(data: bytes, status: int = 200) -> FetchOutboundResult:
    return FetchOutboundResult(status=status, body=data)


def answer_json(value: object, status: int = 200) -> FetchOutboundResult:
    return answer(json.dumps(value, separators=(",", ":")).encode("utf-8"), status)


def answer_status(status: int) -> FetchOutboundResult:
    return answer(b"", status)


def at(url: str, data: bytes) -> Route:
    """Serve ``data`` at exactly ``url``."""
    return lambda asked, _options: answer(data) if asked == url else None


@dataclass
class ScriptedNetwork:
    transport: FetchOutbound
    #: Every address the verifier asked, in order.
    asked: list[str] = field(default_factory=list)


def network(*routes: Route) -> ScriptedNetwork:
    """A transport that answers from ``routes``, first match first, and 500
    otherwise."""
    asked: list[str] = []

    async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        asked.append(url)
        for route in routes:
            result = route(url, options)
            if inspect.isawaitable(result):
                result = await result
            if result is not None:
                return result
        return answer_status(500)

    return ScriptedNetwork(transport, asked)


def koios(tx: CarriedTx, confirmations: int = 50, base: str = KOIOS) -> Route:
    """A Koios explorer at ``base`` that serves the transaction at the given
    depth."""

    def route(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult | None:
        if url == f"{base}/tx_cbor":
            return answer_json([{"tx_hash": tx.tx_hash, "cbor": tx.tx_cbor.hex()}])
        if url == f"{base}/tx_info":
            return answer_json(
                [
                    {
                        "tx_hash": tx.tx_hash,
                        "tx_timestamp": 1700000000,
                        "absolute_slot": 99,
                        "block_height": 1000,
                    }
                ]
            )
        if url == f"{base}/tip":
            return answer_json([{"block_height": 1000 + confirmations - 1}])
        return None

    return route


def permutations(items: Sequence[_T]) -> list[list[_T]]:
    """Every order of ``items``."""
    return [list(order) for order in _permutations(items)]


def codes_at(report: VerifyReport) -> list[str]:
    """Every issue of a report as ``CODE severity path``."""
    return [
        f"{issue.code} {issue.severity} {'.'.join(str(segment) for segment in issue.path)}"
        for issue in report.issues
    ]


def slots_enc(envelope: SealedEnvelope) -> dict[str, object]:
    """The ``enc`` member of an item sealed to recipient keys."""
    slots = [
        {"wrap": slot.wrap, "epk": slot.epk}
        if slot.kem_ct is None
        else {"wrap": slot.wrap, "kem_ct": slot.kem_ct}
        for slot in envelope.slots
    ]
    return {
        "scheme": envelope.scheme,
        "aead": envelope.aead,
        "kem": envelope.kem,
        "nonce": envelope.nonce,
        "slots": slots,
        "slots_mac": envelope.slots_mac,
    }


def passphrase_enc(envelope: PassphraseEnvelope) -> dict[str, object]:
    """The ``enc`` member of an item sealed under a passphrase."""
    return {
        "scheme": envelope.scheme,
        "aead": envelope.aead,
        "nonce": envelope.nonce,
        "passphrase": {
            "alg": envelope.alg,
            "salt": envelope.salt,
            "params": {"m": envelope.params.m, "t": envelope.params.t, "p": envelope.params.p},
        },
    }
