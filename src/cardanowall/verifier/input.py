"""Input validation: every argument of a run is checked once, before anything
else happens.

A value the verifier cannot work with is the caller's mistake, and it is
reported as one: ``VerifierInputError`` is raised before the first network
call, so a bad credential or a mistyped address is never read as a statement
about a record.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final, Literal, TypeGuard, TypeVar

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall.fetch.limits import LIMIT_NAMES, NULLABLE_LIMITS, VerifyLimits
from cardanowall.fetch.transport import FetchOutbound, default_fetch_outbound
from cardanowall.fetch.url import read_http_url
from cardanowall.poe_standard.quote import quote_for_message

from .sources import Gateways
from .types import (
    PROFILE_RANK,
    CardanoNetwork,
    DecryptionPassphrase,
    DecryptionRecipient,
    OnPlaintext,
    OnProgress,
    Profile,
    VerifyOptions,
)

_F = TypeVar("_F")


class VerifierInputError(ValueError):
    """An argument of a run is not usable. ``field`` names it."""

    code: Final = "INVALID_INPUT"

    def __init__(self, field: str, message: str) -> None:
        super().__init__(f"{field} {message}")
        self.field = field


CONFIRMATION_DEPTH_THRESHOLD_DEFAULT: Final = 15

# Arweave has public gateways a verifier may ask by default. IPFS has none
# here on purpose: an IPFS gateway is not the producer's storage provider, and
# a silent default would tie the verifier to a host the record never named.
ARWEAVE_GATEWAY_DEFAULTS: Final[tuple[str, ...]] = (
    "https://turbo-gateway.com",
    "https://arweave.net",
    "https://permagate.io",
)

_KOIOS_URL: Final[Mapping[str, str]] = {
    "mainnet": "https://api.koios.rest/api/v1",
    "preprod": "https://preprod.koios.rest/api/v1",
}
_BLOCKFROST_URL: Final[Mapping[str, str]] = {
    "mainnet": "https://cardano-mainnet.blockfrost.io/api/v0",
    "preprod": "https://cardano-preprod.blockfrost.io/api/v0",
}

#: The latest second of the year 9999: no block time lies beyond it.
MAX_BLOCK_TIME: Final = 253_402_300_799
#: The largest whole number every implementation of the verifier carries
#: exactly.
MAX_SAFE_INTEGER: Final = 2**53 - 1
_MAX_UINT32: Final = 0xFFFF_FFFF

_TX_HASH: Final = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)


def is_integer_in(value: object, low: int, high: int) -> TypeGuard[int]:
    # ``True`` is an ``int`` to Python and a mistake to a caller.
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def check_tx_hash(value: object) -> str:
    if not isinstance(value, str) or _TX_HASH.fullmatch(value) is None:
        raise VerifierInputError("tx_hash", "must be 64 hexadecimal characters")
    return value.lower()


def check_cardano_network(value: object) -> CardanoNetwork:
    if value == "mainnet":
        return "mainnet"
    if value == "preprod":
        return "preprod"
    raise VerifierInputError("cardano_network", 'must be "mainnet" or "preprod"')


def _check_profile(value: object) -> Profile:
    for profile in PROFILE_RANK:
        if value == profile:
            return profile
    raise VerifierInputError("profile", 'must be "core", "signed", "sealed" or "recipient-sealed"')


def check_threshold(value: object) -> int:
    if value is None:
        return CONFIRMATION_DEPTH_THRESHOLD_DEFAULT
    if not is_integer_in(value, 0, _MAX_UINT32):
        raise VerifierInputError(
            "confirmation_depth_threshold", "must be an integer from 0 to 4294967295"
        )
    return value


def check_limits(value: object) -> VerifyLimits:
    if value is None:
        return VerifyLimits()
    if not isinstance(value, VerifyLimits):
        raise VerifierInputError("limits", "must be a VerifyLimits")
    for name in LIMIT_NAMES:
        limit = getattr(value, name)
        if limit is None and name in NULLABLE_LIMITS:
            continue
        if not is_integer_in(limit, 1, MAX_SAFE_INTEGER):
            raise VerifierInputError(
                f"limits.{name}",
                "must be a positive integer, or None for no limit"
                if name in NULLABLE_LIMITS
                else "must be a positive integer",
            )
    return value


@dataclass(frozen=True)
class _Base:
    #: The address as the caller wrote it, without trailing slashes.
    text: str
    #: What it reaches, whatever spelling it was written in: a scheme or a
    #: host in capitals and a port that is the default one change nothing.
    #: So do the ``.`` and ``..`` of a path, which the client resolves before
    #: it sends the request. The rest of the path is compared as it is, because
    #: a server may tell its spellings apart.
    reached: tuple[str, str, int, str]


_ESCAPED_DOT = re.compile(r"%2e", re.IGNORECASE)


def _resolved_path(path: str) -> str:
    """``path`` without its ``.`` and ``..`` segments and trailing slashes."""
    kept: list[str] = []
    for segment in path.split("/")[1:]:
        dots = _ESCAPED_DOT.sub(".", segment)
        if dots == "..":
            del kept[-1:]
        elif dots != ".":
            kept.append(segment)
    return "/".join(["", *kept]).rstrip("/")


# A base address is where requests are built from: anything it carried beyond
# scheme, host, port and path would be sent along or silently dropped.
def _check_base_url(field: str, value: object) -> _Base:
    url = read_http_url(value) if isinstance(value, str) else None
    if url is None or not isinstance(value, str):
        raise VerifierInputError(field, "must be an http or https address")
    if url.has_credentials:
        raise VerifierInputError(field, "must not carry credentials")
    if "?" in value or "#" in value:
        raise VerifierInputError(field, "must not carry a query or a fragment")
    return _Base(value.rstrip("/"), (url.scheme, url.host, url.port, _resolved_path(url.rest)))


def _check_base_urls(field: str, value: object) -> tuple[str, ...]:
    """The base addresses of ``value``, without trailing slashes, in order.
    Two spellings of one address are one entry, the first of them."""
    if not isinstance(value, (list, tuple)):
        raise VerifierInputError(field, "must be a list of addresses")
    bases: dict[tuple[str, str, int, str], str] = {}
    for index, entry in enumerate(value):
        base = _check_base_url(f"{field}[{index}]", entry)
        bases.setdefault(base.reached, base.text)
    return tuple(bases.values())


def check_gateways(*, arweave_gateway_chain: object, ipfs_gateway_chain: object) -> Gateways:
    """The gateways content is fetched from. An empty Arweave chain means
    "the defaults", as an absent one does."""
    arweave = (
        ()
        if arweave_gateway_chain is None
        else _check_base_urls("arweave_gateway_chain", arweave_gateway_chain)
    )
    return Gateways(
        arweave=arweave if len(arweave) > 0 else ARWEAVE_GATEWAY_DEFAULTS,
        ipfs=()
        if ipfs_gateway_chain is None
        else _check_base_urls("ipfs_gateway_chain", ipfs_gateway_chain),
    )


def check_deny_hosts(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or not all(isinstance(entry, str) for entry in value):
        raise VerifierInputError("deny_hosts", "must be a list of host names")
    return tuple(value)


def _check_bytes(field: str, value: object) -> bytes:
    if not isinstance(value, bytes):
        raise VerifierInputError(field, "must be bytes")
    return value


# Bytes supplied by position: the keys are indexes into ``items[]`` and
# ``merkle[]``.
def _check_bytes_by_index(field: str, value: object) -> dict[int, bytes]:
    by_index: dict[int, bytes] = {}
    if value is None:
        return by_index
    if not isinstance(value, Mapping):
        raise VerifierInputError(field, "must map indexes to bytes")
    for key, data in value.items():
        if not is_integer_in(key, 0, MAX_SAFE_INTEGER):
            raise VerifierInputError(
                field,
                f"has the key {quote_for_message(str(key))}, which is not a non-negative integer",
            )
        by_index[key] = _check_bytes(f"{field}[{key}]", data)
    return by_index


def check_callback(field: str, value: _F | None) -> _F | None:
    """A callback of the caller: absent, or something that can be called.
    Found here, a wrong value is an error of the call and not one in the
    middle of a run."""
    if value is not None and not callable(value):
        raise VerifierInputError(field, "must be callable")
    return value


# A credential listed twice is one credential: each is tried once.
def _check_keyring(value: object) -> tuple[tuple[bytes, ...], tuple[str, ...]]:
    recipient_secret_keys: list[bytes] = []
    passphrases: list[str] = []
    if value is None:
        return (), ()
    if not isinstance(value, (list, tuple)):
        raise VerifierInputError("decryption", "must be a list")
    for index, entry in enumerate(value):
        field = f"decryption[{index}]"
        if isinstance(entry, DecryptionRecipient):
            key: object = entry.recipient_secret_key
            if not isinstance(key, bytes) or len(key) != 32:
                raise VerifierInputError(
                    f"{field}.recipient_secret_key", "must be exactly 32 bytes"
                )
            if not any(compare_ct(known, key) for known in recipient_secret_keys):
                recipient_secret_keys.append(key)
        elif isinstance(entry, DecryptionPassphrase):
            passphrase: object = entry.passphrase
            if not isinstance(passphrase, str):
                raise VerifierInputError(f"{field}.passphrase", "must be text")
            if passphrase not in passphrases:
                passphrases.append(passphrase)
        else:
            raise VerifierInputError(
                field, "must be a DecryptionRecipient or a DecryptionPassphrase"
            )
    return tuple(recipient_secret_keys), tuple(passphrases)


# -----------------------------------------------------------------------------
# Explorers
# -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Explorer:
    provider: Literal["koios", "blockfrost"]
    #: The base address, without a trailing slash.
    url: str
    project_id: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class ExplorerSettings:
    cardano_network: CardanoNetwork
    #: In the order they are asked: the Koios chain, then Blockfrost.
    explorers: tuple[Explorer, ...]
    min_explorers: int


def check_explorers(
    *,
    cardano_network: object,
    cardano_gateway_chain: object,
    blockfrost_project_id: object,
    min_explorers: object,
) -> ExplorerSettings:
    network = check_cardano_network(cardano_network)
    explorers = [
        Explorer("koios", url)
        for url in (
            (_KOIOS_URL[network],)
            if cardano_gateway_chain is None
            else _check_base_urls("cardano_gateway_chain", cardano_gateway_chain)
        )
    ]
    if blockfrost_project_id is not None:
        if not isinstance(blockfrost_project_id, str) or blockfrost_project_id == "":
            raise VerifierInputError("blockfrost_project_id", "must be a non-empty text")
        explorers.append(Explorer("blockfrost", _BLOCKFROST_URL[network], blockfrost_project_id))
    if len(explorers) == 0:
        raise VerifierInputError(
            "cardano_gateway_chain",
            "is empty and no blockfrost_project_id is given: there is no explorer to ask",
        )
    wanted = 1 if min_explorers is None else min_explorers
    if not is_integer_in(wanted, 1, MAX_SAFE_INTEGER):
        raise VerifierInputError("min_explorers", "must be a positive integer")
    if wanted > len(explorers):
        raise VerifierInputError(
            "min_explorers",
            f"is {wanted}, but only {len(explorers)} different explorers are configured",
        )
    return ExplorerSettings(network, tuple(explorers), wanted)


# -----------------------------------------------------------------------------
# The settings of one run
# -----------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class RunSettings:
    """What both entry points take, checked and with every default filled in."""

    #: Lower case.
    tx_hash: str
    profile: Profile
    cardano_network: CardanoNetwork
    confirmation_threshold: int
    arweave_gateways: tuple[str, ...]
    ipfs_gateways: tuple[str, ...]
    deny_hosts: tuple[str, ...]
    fetch_content: bool
    limits: VerifyLimits
    recipient_secret_keys: tuple[bytes, ...] = field(repr=False)
    passphrases: tuple[str, ...] = field(repr=False)
    ciphertext_bytes: Mapping[int, bytes]
    merkle_leaves: Mapping[int, bytes]
    on_plaintext: OnPlaintext | None
    on_progress: OnProgress | None
    transport: FetchOutbound


def check_run_input(input: VerifyOptions) -> RunSettings:
    gateways = check_gateways(
        arweave_gateway_chain=input.arweave_gateway_chain,
        ipfs_gateway_chain=input.ipfs_gateway_chain,
    )
    fetch_content: object = input.fetch_content
    if not isinstance(fetch_content, bool):
        raise VerifierInputError("fetch_content", "must be True or False")
    tx_hash = check_tx_hash(input.tx_hash)
    profile = _check_profile(input.profile)
    cardano_network = check_cardano_network(input.cardano_network)
    confirmation_threshold = check_threshold(input.confirmation_depth_threshold)
    deny_hosts = check_deny_hosts(input.deny_hosts)
    limits = check_limits(input.limits)
    recipient_secret_keys, passphrases = _check_keyring(input.decryption)
    return RunSettings(
        tx_hash=tx_hash,
        profile=profile,
        cardano_network=cardano_network,
        confirmation_threshold=confirmation_threshold,
        arweave_gateways=gateways.arweave,
        ipfs_gateways=gateways.ipfs,
        deny_hosts=deny_hosts,
        fetch_content=fetch_content,
        limits=limits,
        recipient_secret_keys=recipient_secret_keys,
        passphrases=passphrases,
        ciphertext_bytes=_check_bytes_by_index("ciphertext_bytes", input.ciphertext_bytes),
        merkle_leaves=_check_bytes_by_index("merkle_leaves", input.merkle_leaves),
        on_plaintext=check_callback("on_plaintext", input.on_plaintext),
        on_progress=check_callback("on_progress", input.on_progress),
        transport=check_callback("fetch_outbound", input.fetch_outbound) or default_fetch_outbound,
    )


# -----------------------------------------------------------------------------
# Chain facts stated by the caller
# -----------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class CallerChainFactsSettings:
    metadata_cbor: bytes
    confirmation_depth: int
    block_time: int
    block_slot: int | None
    tx_cbor: bytes | None


def check_caller_chain_facts(
    *,
    metadata_cbor: object,
    confirmation_depth: object,
    block_time: object,
    block_slot: object,
    tx_cbor: object,
) -> CallerChainFactsSettings:
    # A transaction in a block has depth = tip - block + 1, so at least 1.
    if not is_integer_in(confirmation_depth, 1, MAX_SAFE_INTEGER):
        raise VerifierInputError(
            "confirmation_depth",
            "must be an integer of at least 1: a transaction in the tip block has depth 1",
        )
    if not is_integer_in(block_time, 0, MAX_BLOCK_TIME):
        raise VerifierInputError(
            "block_time", f"must be an integer from 0 to {MAX_BLOCK_TIME} (POSIX seconds)"
        )
    if block_slot is not None and not is_integer_in(block_slot, 0, MAX_SAFE_INTEGER):
        raise VerifierInputError("block_slot", f"must be an integer from 0 to {MAX_SAFE_INTEGER}")
    return CallerChainFactsSettings(
        metadata_cbor=_check_bytes("metadata_cbor", metadata_cbor),
        confirmation_depth=confirmation_depth,
        block_time=block_time,
        block_slot=block_slot,
        tx_cbor=None if tx_cbor is None else _check_bytes("tx_cbor", tx_cbor),
    )


__all__ = [
    "ARWEAVE_GATEWAY_DEFAULTS",
    "CONFIRMATION_DEPTH_THRESHOLD_DEFAULT",
    "MAX_BLOCK_TIME",
    "MAX_SAFE_INTEGER",
    "CallerChainFactsSettings",
    "Explorer",
    "ExplorerSettings",
    "RunSettings",
    "VerifierInputError",
    "check_callback",
    "check_caller_chain_facts",
    "check_cardano_network",
    "check_deny_hosts",
    "check_explorers",
    "check_gateways",
    "check_limits",
    "check_run_input",
    "check_threshold",
    "check_tx_hash",
]
