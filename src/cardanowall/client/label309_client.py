from __future__ import annotations

from types import TracebackType
from typing import Self

import httpx

from .account import AccountNamespace
from .invalid_client_config_error import InvalidClientConfigError
from .poe import PoeNamespace
from .records import RecordsNamespace
from .transport import ClientTimeouts, ResolvedConfig, direct_http_client


def _resolve_base_url(base_url: str | None) -> str:
    """Validate and normalise the gateway base URL.

    ``base_url`` is REQUIRED and is the FULL versioned base — it includes the
    API version segment (e.g. ``https://gateway.example.com/api/v1``). Each
    request appends only a resource suffix (``/records``, ``/poe/quote``, …)
    to it, so the version lives entirely in the configured base. Pointing the
    client at a future ``/api/v2`` gateway is therefore a config change, not a
    code change.

    The client is gateway-agnostic: it targets whatever HTTP base the caller
    supplies (the cardanowall service, a self-hosted Label 309 gateway, a local
    dev server) and never assumes a default vendor host. Leading/trailing ASCII
    whitespace is trimmed first, so a whitespace-only value is rejected and the
    returned base matches the other SDKs byte-for-byte before the trailing-slash
    strip runs. A missing or empty value cannot be resolved into a target, so it
    raises :class:`InvalidClientConfigError`.
    """
    trimmed = base_url.strip() if base_url is not None else ""
    if trimmed == "":
        raise InvalidClientConfigError(
            "Label309Client: base_url is required. Pass the full versioned base "
            "of the Label 309 gateway to target, including the API version "
            "segment (e.g. base_url='https://gateway.example.com/api/v1')."
        )
    return trimmed


class Label309Client:
    """Top-level HTTP client wrapping a Label 309 gateway REST API.

    Gateway-agnostic: ``base_url`` is required and used verbatim. It is the
    FULL versioned base, including the API version segment (e.g.
    ``https://gateway.example.com/api/v1``); every request appends only a
    resource suffix to it. ``api_key`` is an opaque bearer token forwarded as
    ``Authorization: Bearer <key>`` with no parsing or inference: a
    third-party gateway may issue keys in any format. The one thing it must
    be is a value a request header can carry, which is visible ASCII only. A
    key with a space, a line break or any other character raises
    :class:`InvalidClientConfigError`, in a message that does not contain the
    key. With no key the client is anonymous (read-only).

    PoE submissions debit a USD micro-cents balance. Acquire a price lock
    via ``client.poe.quote(...)`` first; the resulting ``quote_id`` is
    consumed by the publish call. Top up via the gateway's billing surface.

    Every request has a time limit that runs from sending it to the end of
    its answer; ``timeouts`` (:class:`ClientTimeouts`) sets the two base
    limits. The client keeps the time itself, so the limits hold with a
    caller-supplied ``http_client`` too, whatever timeouts that client was
    built with.

    Without an ``http_client`` of the caller's, a proxy the environment names
    (``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY``, less the hosts in
    ``NO_PROXY``) is used for every host but this machine: a request to
    ``localhost``, to an address in 127.0.0.0/8 or to ``::1`` is always sent
    directly. An ``http_client`` that is passed in is used as it is.

    Async-canonical: every namespace method returns a coroutine. For sync use,
    wrap calls in ``asyncio.run(...)``. Use as an async context manager to
    close the underlying ``httpx.AsyncClient`` cleanly:

        async with Label309Client(base_url="https://gateway.example.com/api/v1") as client:
            resource = await client.records.get(tx_hash)
    """

    poe: PoeNamespace
    records: RecordsNamespace
    account: AccountNamespace

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeouts: ClientTimeouts | None = None,
    ) -> None:
        self._owns_client = http_client is None
        self._http_client = http_client if http_client is not None else httpx.AsyncClient()
        # With the default client comes one without a proxy, for a gateway on
        # this machine. A client the caller supplies sends everything itself.
        self._direct_client = direct_http_client() if http_client is None else None
        # `_resolve_base_url` has already trimmed surrounding whitespace; strip
        # AT MOST ONE trailing slash here (matching the sdk-ts/sdk-rs
        # normalisation), then append resource suffixes verbatim. A base that
        # ends "…/" collapses to "…"; a doubled "…//" keeps one slash so the
        # join byte-matches the other SDKs.
        resolved = _resolve_base_url(base_url)
        self._base_url = resolved[:-1] if resolved.endswith("/") else resolved
        # One configuration serves every namespace. The key lives only there,
        # in a field left out of the debug form.
        config = ResolvedConfig(
            base_url=self._base_url,
            api_key=api_key,
            http_client=self._http_client,
            timeouts=timeouts if timeouts is not None else ClientTimeouts(),
            direct_http_client=self._direct_client,
        )
        self.poe = PoeNamespace(config)
        self.records = RecordsNamespace(config)
        self.account = AccountNamespace(config)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http_client.aclose()
        if self._direct_client is not None:
            await self._direct_client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()


__all__ = ["ClientTimeouts", "InvalidClientConfigError", "Label309Client"]
