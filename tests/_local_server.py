"""A local HTTP server whose every answer is scripted by the test: it can stay
silent, send a body in pieces, or never finish one."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field


@dataclass
class Exchange:
    """One request and the means to answer it."""

    path: str
    headers: Mapping[str, str]
    _writer: asyncio.StreamWriter
    #: Whether the answer was written to its end.
    finished: bool = False

    async def head(self, status: int = 200, headers: Mapping[str, str] | None = None) -> None:
        lines = [f"HTTP/1.1 {status} X", "connection: close"]
        lines += [f"{name}: {value}" for name, value in (headers or {}).items()]
        self._writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        await self._writer.drain()

    async def write(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def answer(
        self, body: bytes, status: int = 200, headers: Mapping[str, str] | None = None
    ) -> None:
        await self.head(status, {"content-length": str(len(body)), **(headers or {})})
        await self.write(body)
        self.finished = True


Handler = Callable[[Exchange], Awaitable[None]]


# How long a wait for something that must happen may take. Nothing waits this
# long unless it is broken: a machine that is busy with other work answers
# late, and a test must not take that for a fault.
PATIENCE_S = 10.0

# How often the server looks for new connections.
_LOOK_EVERY_S = 0.001


@dataclass
class LocalServer:
    """A server on a port of this machine.

    It accepts its connections itself, at moments of its own choosing, so that
    closing it is exact: whoever connected before that moment is served, and
    nobody after it.
    """

    url: str
    _handler: Handler
    _listener: socket.socket
    #: Paths of the requests received so far, in order.
    requests: list[str] = field(default_factory=list)
    #: How many answers were sent to their end.
    answered_whole: int = 0
    _connections: set[asyncio.Task[None]] = field(default_factory=set)
    _next_look: asyncio.TimerHandle | None = None

    def _look(self) -> None:
        self._accept_waiting()
        self._next_look = asyncio.get_running_loop().call_later(_LOOK_EVERY_S, self._look)

    def _accept_waiting(self) -> None:
        """Take up every connection that waits to be accepted."""
        while True:
            try:
                accepted, _ = self._listener.accept()
            except ConnectionAbortedError:
                continue
            except (BlockingIOError, InterruptedError):
                return
            accepted.setblocking(False)
            task = asyncio.ensure_future(self._connection(accepted))
            self._connections.add(task)
            task.add_done_callback(self._connections.discard)

    async def _connection(self, accepted: socket.socket) -> None:
        try:
            reader, writer = await asyncio.open_connection(sock=accepted)
        except BaseException:
            accepted.close()
            raise
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
            lines = head.split("\r\n")
            path = lines[0].split(" ")[1]
            headers = {
                name.strip().lower(): value.strip()
                for name, _, value in (line.partition(":") for line in lines[1:] if line)
            }
            length = int(headers.get("content-length", "0"))
            if length > 0:
                await reader.readexactly(length)
            self.requests.append(path)
            exchange = Exchange(path=path, headers=headers, _writer=writer)
            answering = asyncio.ensure_future(self._handler(exchange))
            # The end of the client's side of the connection: it went away.
            gone = asyncio.ensure_future(reader.read())
            try:
                await asyncio.wait({answering, gone}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pending in (answering, gone):
                    pending.cancel()
                await asyncio.gather(answering, gone, return_exceptions=True)
                if exchange.finished:
                    self.answered_whole += 1
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            with contextlib.suppress(ConnectionError):
                writer.close()

    async def close(self) -> None:
        """Stop the server once it has read all that was sent to it.

        The test is over, so every client has closed its connection, and each
        connection ends by itself when the server has read it to that point: a
        request is on record though its client gave up before the server came
        to read it. A client that is still connected has outlived its call,
        which no test allows.
        """
        assert self._next_look is not None
        self._next_look.cancel()
        self._accept_waiting()
        self._listener.close()
        if self._connections:
            await asyncio.wait(self._connections, timeout=PATIENCE_S)
        left = list(self._connections)
        for connection in left:
            connection.cancel()
        await asyncio.gather(*left, return_exceptions=True)
        assert not left, "a client was still connected when the test ended"

    async def received(self, count: int = 1) -> None:
        """Wait until ``count`` requests have arrived."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + PATIENCE_S
        while len(self.requests) < count:
            assert loop.time() < deadline, "the request did not arrive"
            await asyncio.sleep(0.002)

    async def went_away(self) -> bool:
        """Whether every client that came has closed its connection, and none
        stayed for the end of its answer.

        A client that gave up before its request arrived left nothing to
        close, which is as good. One that is still connected when the patience
        of the test is over does not go.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + PATIENCE_S
        self._accept_waiting()
        while self._connections and loop.time() < deadline:
            await asyncio.sleep(0.002)
        return not self._connections and self.answered_whole == 0


async def start_server(handler: Handler) -> LocalServer:
    listener = socket.create_server(("127.0.0.1", 0))
    listener.setblocking(False)
    port: int = listener.getsockname()[1]
    server = LocalServer(url=f"http://127.0.0.1:{port}", _handler=handler, _listener=listener)
    server._look()
    return server


async def silent(_exchange: Exchange) -> None:
    """Accepts the request and never answers."""
    await asyncio.Event().wait()


def drip(
    *,
    pieces: int | None,
    piece_bytes: int,
    every_ms: float,
    finish: bool = True,
    fill: int = 0x61,
) -> Handler:
    """Sends ``pieces`` pieces of ``piece_bytes`` bytes (without end when
    ``pieces`` is ``None``), one every ``every_ms``, and ends the answer after
    the last one unless ``finish`` is false."""

    async def handler(exchange: Exchange) -> None:
        await exchange.head(200, {"content-type": "application/octet-stream"})
        piece = bytes([fill]) * piece_bytes
        sent = 0
        while pieces is None or sent < pieces:
            await asyncio.sleep(every_ms / 1000)
            await exchange.write(piece)
            sent += 1
        if finish:
            exchange.finished = True
            return
        await asyncio.Event().wait()

    return handler


def endless_bytes(every_ms: float) -> Handler:
    """Sends one byte every ``every_ms`` and never stops."""
    return drip(pieces=None, piece_bytes=1, every_ms=every_ms)


def break_off_after(sent: int, declared: int | None = None) -> Handler:
    """Announces a body of ``declared`` bytes, sends ``sent`` of it, and ends
    the connection. The client reads what was sent and then finds the
    connection closed, short of what was announced."""

    async def handler(exchange: Exchange) -> None:
        await exchange.head(
            200,
            {
                "content-type": "application/octet-stream",
                "content-length": str(declared if declared is not None else sent * 4),
            },
        )
        await exchange.write(b"a" * sent)

    return handler
