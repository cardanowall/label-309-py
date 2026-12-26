"""A stub Label 309 gateway for client tests, served through
:class:`httpx.MockTransport`.

It models the routes the publish helpers drive: the price quote, the
single-request upload, one upload session (create, chunk PUT, complete, status,
abandon), one storage attempt, and the publish. Every route can be scripted to
fail, and every request is recorded, so a test asserts what the client did on
the wire: which requests it sent, in which order, with which bodies, and which
it repeated.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, cast

import httpx

from cardanowall.client.label309_client import Label309Client
from cardanowall.client.transport import ClientTimeouts

API_KEY = "opaque-bearer-fixture-token"
BASE = "http://test.example/api/v1"
UPLOADS = "/api/v1/poe/uploads"
SESSIONS = "/api/v1/poe/uploads/sessions"

# A scripted answer that never arrives: the request stays open until the
# client gives up on it or the test cancels it.
HANG = "hang"
# A scripted place-holder: this request is served normally, the next scripted
# answer applies to the request after it.
PASS = "pass"


def client_for(handler: Any, *, timeouts: ClientTimeouts | None = None) -> Label309Client:
    return Label309Client(
        api_key=API_KEY,
        base_url=BASE,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        timeouts=timeouts,
    )


def problem(status: int, code: str, **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        headers=headers,
        json={"type": "about:blank", "title": code, "status": status, "code": code},
    )


def accepted_upload(attempt_id: str) -> httpx.Response:
    return httpx.Response(
        200, json={"uploads": [{"idx": 0, "accepted": True, "attempt_id": attempt_id}]}
    )


def refused_upload(code: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={"uploads": [{"idx": 0, "ok": False, "error": {"code": code, "detail": "nope"}}]},
    )


def multipart_file(content: bytes) -> bytes:
    """The bytes of the ``file_0`` part of a multipart upload body."""
    marker = b'name="file_0"'
    start = content.find(marker)
    assert start >= 0, "the upload carries file_0"
    tail = content[start:]
    data_start = tail.find(b"\r\n\r\n") + 4
    data_end = tail.find(b"\r\n--", data_start)
    return tail[data_start:data_end]


@dataclass(frozen=True)
class Sent:
    """One request the gateway received."""

    kind: str
    method: str
    path: str
    headers: httpx.Headers
    content: bytes

    def json(self) -> dict[str, Any]:
        return cast("dict[str, Any]", json.loads(self.content))


class StubGateway:
    """A minimal content-addressed gateway.

    ``script`` maps a route kind (``quote``, ``uploads``, ``create``,
    ``status``, ``chunk``, ``complete``, ``delete``, ``attempt``, ``publish``)
    to answers served before the normal behaviour: an ``httpx.Response``, an
    exception to raise as a broken exchange, :data:`HANG`, or :data:`PASS`.
    """

    def __init__(
        self,
        *,
        chunk_bytes: int = 16,
        dedup_at_create: bool = False,
        complete_mode: str = "ok",  # 'ok' | 'accepted'
    ) -> None:
        self.chunk_bytes = chunk_bytes
        self.dedup_at_create = dedup_at_create
        self.complete_mode = complete_mode
        self.session_id = "11111111-1111-1111-1111-111111111111"
        self.attempt_id = "22222222-2222-2222-2222-222222222222"
        self.session_state = "open"
        self.session_uri: str | None = None
        self.total_bytes = 0
        self.chunk_count = 0
        self.declared_sha256 = ""
        self.received: set[int] = set()
        self.chunks: dict[int, bytes] = {}
        self.sent: list[Sent] = []
        self.digests: dict[int, str] = {}
        self.script: dict[str, list[Any]] = {}
        # The states the attempt endpoint reports, one per poll; the last one
        # repeats.
        self.attempt_states: list[str] = ["committed"]
        # Dropped server-side at the first complete, to exercise the
        # incomplete-upload resend.
        self.drop_on_first_complete: set[int] = set()
        self._complete_attempts = 0
        # The price every quote locks, and when it expires.
        self.quote_amount = "42"
        self.quote_expires_at = "2100-01-01T00:00:00Z"
        self._quotes = 0

    # -- what the tests ask about -------------------------------------------

    @property
    def calls(self) -> list[tuple[str, str]]:
        return [(request.method, request.path) for request in self.sent]

    @property
    def kinds(self) -> list[str]:
        return [request.kind for request in self.sent]

    def of(self, kind: str) -> list[Sent]:
        return [request for request in self.sent if request.kind == kind]

    def count(self, kind: str) -> int:
        return len(self.of(kind))

    @property
    def idempotency_keys(self) -> list[tuple[str, str | None]]:
        return [(r.kind, r.headers.get("idempotency-key")) for r in self.sent]

    @property
    def put_count(self) -> int:
        return self.count("chunk")

    @property
    def abandoned(self) -> bool:
        return self.count("delete") > 0

    def put_indices(self) -> list[int]:
        return [int(r.path.rsplit("/", 1)[1]) for r in self.of("chunk")]

    def assembled(self) -> bytes:
        """The session's bytes as the chunks received so far spell them."""
        return b"".join(self.chunks[index] for index in sorted(self.chunks))

    def seed_session(self, *, total_bytes: int, received: set[int]) -> None:
        """Put the gateway in the state an earlier, interrupted upload left."""
        self.total_bytes = total_bytes
        self.chunk_count = max(1, -(-total_bytes // self.chunk_bytes))
        self.declared_sha256 = "de" * 32
        self.received = set(received)

    # -- routing --------------------------------------------------------------

    def _kind(self, method: str, path: str) -> str:
        session = f"{SESSIONS}/{self.session_id}"
        routes = {
            ("POST", "/api/v1/poe/quote"): "quote",
            ("POST", UPLOADS): "uploads",
            ("POST", SESSIONS): "create",
            ("GET", session): "status",
            ("POST", f"{session}/complete"): "complete",
            ("DELETE", session): "delete",
            ("POST", "/api/v1/poe/publish"): "publish",
        }
        known = routes.get((method, path))
        if known is not None:
            return known
        if method == "PUT" and path.startswith(f"{session}/chunks/"):
            return "chunk"
        if method == "GET" and path.startswith("/api/v1/poe/uploads/attempts/"):
            return "attempt"
        return "unknown"

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        method = request.method
        path = request.url.path
        kind = self._kind(method, path)
        self.sent.append(
            Sent(
                kind=kind,
                method=method,
                path=path,
                headers=request.headers,
                content=request.content,
            )
        )

        if kind == "uploads":
            # Also when the answer is scripted: the attempt it may name is
            # about this file.
            data = multipart_file(request.content)
            self.declared_sha256 = hashlib.sha256(data).hexdigest()
            self.total_bytes = len(data)

        scripted = self.script.get(kind)
        answer = scripted.pop(0) if scripted else PASS
        if answer == HANG:
            await asyncio.Event().wait()
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        assert answer == PASS

        if kind == "quote":
            return self._quote()
        if kind == "uploads":
            return self._single_shot()
        if kind == "create":
            return self._create(request)
        if kind == "status":
            return self._status()
        if kind == "chunk":
            return self._put_chunk(request, int(path.rsplit("/", 1)[1]))
        if kind == "complete":
            return self._complete()
        if kind == "delete":
            return httpx.Response(204)
        if kind == "attempt":
            return self._attempt()
        if kind == "publish":
            return self._publish()
        return problem(404, "not-found")

    def _quote(self) -> httpx.Response:
        self._quotes += 1
        return httpx.Response(
            200,
            json={
                "quote_id": f"quote-{self._quotes}",
                "amount": self.quote_amount,
                "currency": "USD",
                "expires_at": self.quote_expires_at,
            },
        )

    def _publish(self) -> httpx.Response:
        return httpx.Response(
            202,
            json={
                "id": "poe_06bqrjg0csvqfanaqexvqexvqc",
                "tx_hash": None,
                "status": "submitting",
                "items_count": 1,
                "signed": False,
                "sealed": True,
                "items": [],
                "conformance_profile": "sealed",
            },
        )

    def _single_shot(self) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "uploads": [
                    {
                        "idx": 0,
                        "ok": True,
                        "uri": "ar://" + "S" * 43,
                        "sha256": self.declared_sha256,
                        "bytes": self.total_bytes,
                        "charged_usd_micros": 7,
                    }
                ]
            },
        )

    def _create(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.declared_sha256 = body["sha256"]
        self.total_bytes = body["total_bytes"]
        if self.dedup_at_create:
            return httpx.Response(
                200,
                json={
                    "deduplicated": True,
                    "uri": "ar://" + "D" * 43,
                    "sha256": self.declared_sha256,
                    "bytes": self.total_bytes,
                    "charged_usd_micros": 0,
                },
            )
        self.chunk_count = max(1, -(-self.total_bytes // self.chunk_bytes))
        return httpx.Response(
            201,
            json={
                "session_id": self.session_id,
                "chunk_bytes": self.chunk_bytes,
                "chunk_count": self.chunk_count,
                "received": [],
                "expires_at": "2026-06-16T00:00:00Z",
                "max_chunk_bytes": self.chunk_bytes,
            },
        )

    def _status(self) -> httpx.Response:
        missing = [i for i in range(self.chunk_count) if i not in self.received]
        return httpx.Response(
            200,
            json={
                "session_id": self.session_id,
                "state": self.session_state,
                "sha256": self.declared_sha256,
                "total_bytes": self.total_bytes,
                "chunk_bytes": self.chunk_bytes,
                "chunk_count": self.chunk_count,
                "received": sorted(self.received),
                "missing": missing,
                "attempt_id": None,
                "uri": self.session_uri,
            },
        )

    def _put_chunk(self, request: httpx.Request, index: int) -> httpx.Response:
        digest_header = request.headers.get("digest", "")
        expected = "sha-256=" + base64.b64encode(hashlib.sha256(request.content).digest()).decode()
        if digest_header != expected:
            return problem(400, "chunk-digest-mismatch")
        self.digests[index] = digest_header
        self.chunks[index] = request.content
        self.received.add(index)
        remaining = self.chunk_count - len(self.received)
        return httpx.Response(
            200,
            json={
                "index": index,
                "received": sorted(self.received),
                "remaining": remaining,
                "complete": remaining == 0,
            },
        )

    def _complete(self) -> httpx.Response:
        self._complete_attempts += 1
        if self._complete_attempts == 1 and self.drop_on_first_complete:
            # Simulate dropped writes: forget some chunks and report 409.
            self.received -= self.drop_on_first_complete
            self.drop_on_first_complete = set()
            return problem(409, "incomplete-upload")
        if len(self.received) < self.chunk_count:
            return problem(409, "incomplete-upload")
        if self.complete_mode == "accepted":
            return httpx.Response(200, json={"accepted": True, "attempt_id": self.attempt_id})
        return httpx.Response(
            200,
            json={
                "ok": True,
                "uri": "ar://" + "C" * 43,
                "sha256": self.declared_sha256,
                "bytes": self.total_bytes,
                "charged_usd_micros": 12345,
            },
        )

    def _attempt(self) -> httpx.Response:
        state = self.attempt_states[0]
        if len(self.attempt_states) > 1:
            self.attempt_states.pop(0)
        body: dict[str, Any] = {
            "attempt_id": self.attempt_id,
            "state": state,
            "sha256": self.declared_sha256,
            "bytes": self.total_bytes,
            "backend": "arweave",
        }
        if state == "committed":
            body["uri"] = "ar://" + "C" * 43
            body["charged_usd_micros"] = 12345
        if state == "released":
            body["reason"] = "provider_rejected"
        return httpx.Response(200, json=body)


# What the stub answers for a file stored in one request, by a completed
# session (or its attempt), and by a create-time dedup.
SINGLE_SHOT_URI = "ar://" + "S" * 43
ASSEMBLED_URI = "ar://" + "C" * 43
DEDUPED_URI = "ar://" + "D" * 43
