"""A request to this machine is never handed to a proxy the environment names.

One listener plays the gateway on 127.0.0.1 and a second one the proxy that
``HTTP_PROXY`` and ``ALL_PROXY`` point to. A client built the default way
then asks once per host of the shared vectors, and the test looks at where
each request arrived.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest

from cardanowall.client import ClientTimeouts, Label309Client

from ._local_server import PATIENCE_S

_VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "client" / "loopback-hosts.json").read_text()
)["vectors"]


class _Listener:
    """Answers every request with an empty JSON object and keeps each
    request's first line and its ``Authorization`` header."""

    def __init__(self) -> None:
        self.seen: list[str] = []
        self.credentials: list[str] = []
        self._server: asyncio.Server | None = None

    async def _answer(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
            lines = head.split("\r\n")
            self.seen.append(lines[0])
            self.credentials += [
                line.split(":", 1)[1].strip()
                for line in lines[1:]
                if line.lower().startswith("authorization:")
            ]
            writer.write(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                b"content-length: 2\r\nconnection: close\r\n\r\n{}"
            )
            await writer.drain()
        writer.close()

    async def __aenter__(self) -> int:
        self._server = await asyncio.start_server(self._answer, "127.0.0.1", 0)
        port: int = self._server.sockets[0].getsockname()[1]
        return port

    async def __aexit__(self, *_: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()


def _proxy_in_environment(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{port}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


# Hosts of the vectors that lead to the address the gateway listens on. The
# other spellings of this machine answer nowhere.
_REACH_THE_GATEWAY = ("127.0.0.1", "localhost")


async def _ask(
    base_url: str,
    http_client: httpx.AsyncClient | None = None,
    *,
    request_seconds: float = PATIENCE_S,
) -> None:
    """One request of a client for that gateway. How it ends is not looked at
    here (some of the hosts answer nowhere); the listeners tell where it
    arrived. A listener answers at once, so a request that reaches one has
    all the time a busy machine may need."""
    async with Label309Client(
        base_url=base_url,
        api_key="opaque-bearer-token",
        http_client=http_client,
        timeouts=ClientTimeouts(request_seconds=request_seconds),
    ) as client:
        with contextlib.suppress(Exception):
            await client.account.balance()


def test_this_machine_is_contacted_directly_whatever_proxy_the_environment_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gateway, proxy = _Listener(), _Listener()

    async def run() -> None:
        async with gateway as port, proxy as proxy_port:
            _proxy_in_environment(monkeypatch, proxy_port)
            for index, vector in enumerate(_VECTORS):
                answered = not vector["direct"] or vector["host"] in _REACH_THE_GATEWAY
                await _ask(
                    f"http://{vector['host']}:{port}/api/v1/host/{index}",
                    # Only a host that answers nowhere is given up soon.
                    request_seconds=PATIENCE_S if answered else 0.2,
                )

    asyncio.run(run())

    # The proxy was asked for exactly the hosts that are not this machine,
    # each once, in order. Every request names its vector in the path.
    assert [int(re.search(r"/host/(\d+)/", line)[1]) for line in proxy.seen] == [  # type: ignore[index]
        index for index, vector in enumerate(_VECTORS) if not vector["direct"]
    ]
    # A proxy is asked for the whole URL, a gateway for the path alone.
    assert all(line.startswith("GET http://") for line in proxy.seen)
    # And the gateway was reached under the spellings that lead to the address
    # it listens on, credential included.
    for reached in ("127.0.0.1", "localhost"):
        index = next(i for i, vector in enumerate(_VECTORS) if vector["host"] == reached)
        assert f"GET /api/v1/host/{index}/account/balance HTTP/1.1" in gateway.seen
    assert set(gateway.credentials) == {"Bearer opaque-bearer-token"}


def test_an_http_client_of_the_callers_is_used_as_it_is(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gateway, proxy = _Listener(), _Listener()

    async def run() -> int:
        async with gateway as port, proxy as proxy_port:
            _proxy_in_environment(monkeypatch, proxy_port)
            async with httpx.AsyncClient() as own:
                await _ask(f"http://127.0.0.1:{port}/api/v1", own)
            return port

    port = asyncio.run(run())

    assert gateway.seen == []
    assert proxy.seen == [f"GET http://127.0.0.1:{port}/api/v1/account/balance HTTP/1.1"]
