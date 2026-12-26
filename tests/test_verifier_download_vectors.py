"""The shared vectors of ``download_content``: each is one call against a
script of gateway answers, with the requests it must make and the way it must
end. Every vector runs twice: into a target with plain methods and into one
with ``async`` methods."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from cardanowall.verifier import (
    DownloadProgress,
    DownloadResult,
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifierInputError,
    VerifyLimits,
    download_content,
    parse_content_range,
    parse_unsatisfied_range,
)

from ._download import AsyncMemoryTarget, MemoryTarget

_FILE = json.loads(
    (Path(__file__).parent / "fixtures" / "verifier" / "download.json").read_text(encoding="utf-8")
)

# The words of the vectors for what this package spells in its own way.
_LIMIT_NAMES = {
    "maxFetchBytes": "max_fetch_bytes",
    "maxTotalFetchBytes": "max_total_fetch_bytes",
    "maxFetchAttempts": "max_fetch_attempts",
}
_LIMIT_OF_THE_VECTORS = {name: word for word, name in _LIMIT_NAMES.items()}
_OUTCOME_OF_THE_VECTORS = {"record_mismatch": "recordMismatch"}
_REASON_OF_THE_VECTORS = {"too_large": "tooLarge"}
_FIELD_NAMES = {
    "resumeFrom": "resume_from",
    "expected.hashes": "hashes",
    "expected.hashes.sha2-256": "hashes.sha2-256",
}


def _bytes_of(part: str | dict[str, Any]) -> bytes:
    """Bytes as the file writes them: text, or one text many times."""
    text = part if isinstance(part, str) else part["repeat"] * part["times"]
    return text.encode("utf-8")


@pytest.mark.parametrize(
    "entry", _FILE["contentRanges"], ids=[entry["header"] for entry in _FILE["contentRanges"]]
)
def test_content_range_of_an_answer_to_a_range_request(entry: dict[str, Any]) -> None:
    stated = parse_content_range(entry["header"])
    shown = (
        None
        if stated is None
        else {"start": stated.start, "end": stated.end, "total": stated.total}
    )
    assert shown == entry["range"]


@pytest.mark.parametrize(
    "entry",
    _FILE["unsatisfiedRanges"],
    ids=[entry["header"] for entry in _FILE["unsatisfiedRanges"]],
)
def test_content_range_of_a_416(entry: dict[str, Any]) -> None:
    assert parse_unsatisfied_range(entry["header"]) == entry["size"]


class _TargetError(Exception):
    pass


class _JudgeError(Exception):
    pass


class _ScriptedBody:
    """The body of one exchange: its pieces, and then how it ends."""

    def __init__(self, exchange: dict[str, Any], cancel: Any) -> None:
        self._pieces = iter(exchange.get("body", []))
        self._breaks_off = exchange.get("breaksOff") is True
        self._cancel = cancel if exchange.get("cancel") is True else None

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        piece = next(self._pieces, None)
        if piece is not None:
            return _bytes_of(piece)
        if self._breaks_off:
            raise ConnectionError("the connection was lost")
        if self._cancel is not None:
            self._cancel()
            # The caller gave up while the next piece was awaited.
            await asyncio.Event().wait()
        raise StopAsyncIteration


def _shown(result: DownloadResult) -> dict[str, Any]:
    """A result in the words of the vectors, without what they do not pin:
    the audit trail and the text of a failure."""
    shown: dict[str, Any] = {
        "outcome": _OUTCOME_OF_THE_VECTORS.get(result.outcome, result.outcome),
        "received": result.received,
        "failures": [],
    }
    for failure in result.failures:
        row: dict[str, Any] = {"uri": failure.uri}
        if failure.gateway is not None:
            row["gateway"] = failure.gateway
        row["reason"] = _REASON_OF_THE_VECTORS.get(failure.reason, failure.reason)
        if failure.host is not None:
            row["host"] = failure.host
        shown["failures"].append(row)
    if result.uri is not None:
        shown["uri"] = result.uri
    if result.gateway is not None:
        shown["gateway"] = result.gateway
    if result.limit is not None:
        shown["limit"] = _LIMIT_OF_THE_VECTORS[result.limit]
    return shown


def _progress_shown(step: DownloadProgress) -> dict[str, Any]:
    shown: dict[str, Any] = {"received": step.received}
    if step.total is not None:
        shown["total"] = step.total
    shown["gateway"] = step.gateway
    return shown


async def _replay(vector: dict[str, Any], target_form: str) -> None:
    given, exchanges, ends = vector["input"], vector["exchanges"], vector["ends"]
    target_error = _TargetError("the target is full")
    judge_error = _JudgeError("the judge has no key")
    calls: list[asyncio.Task[DownloadResult]] = []

    # The script: request number n gets answer number n, whatever it asks.
    # What it asked is compared with the script afterwards.
    asked: list[dict[str, str]] = []

    async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        exchange = exchanges[len(asked)] if len(asked) < len(exchanges) else None
        request = {"url": url}
        requested_range = (options.headers or {}).get("range")
        if requested_range is not None:
            request["range"] = requested_range
        asked.append(request)
        if exchange is None:
            raise AssertionError("a request the script does not know")
        if exchange["status"] is None:
            raise ConnectionError("no connection")
        return FetchOutboundResult(
            status=exchange["status"],
            location=exchange.get("location"),
            content_range=exchange.get("contentRange"),
            content_length=exchange.get("contentLength"),
            body=_ScriptedBody(exchange, lambda: calls[0].cancel()),
        )

    initial = given.get("target", "").encode("utf-8")
    memory = MemoryTarget(initial) if target_form == "plain" else AsyncMemoryTarget(initial)
    writes = 0

    class Target:
        """The memory target, with the write the vector makes fail."""

        truncate = memory.truncate
        read = memory.read

        def write(self, piece: bytes, position: int) -> Any:
            nonlocal writes
            writes += 1
            if writes == given.get("targetFailsAtWrite"):
                raise target_error
            return memory.write(piece, position)

    expected: dict[str, Any]
    if "hashes" in given["expected"]:
        expected = {
            "hashes": {
                alg: bytes.fromhex(digest) for alg, digest in given["expected"]["hashes"].items()
            }
        }
    else:
        told = given["expected"]["judge"]

        async def judge(content: AsyncIterator[bytes], length: int) -> bool:
            if told.get("fails") is True:
                raise judge_error
            whole = b"".join([piece async for piece in content])
            assert len(whole) == length
            accepts: str = told["accepts"]
            return whole.decode("utf-8") == accepts

        expected = {"judge": judge}

    options: dict[str, Any] = {
        "uris": given["uris"],
        "arweave_gateway_chain": given["arweaveGatewayChain"],
    }
    if "ipfsGatewayChain" in given:
        options["ipfs_gateway_chain"] = given["ipfsGatewayChain"]
    if "denyHosts" in given:
        options["deny_hosts"] = given["denyHosts"]
    if "limits" in given:
        options["limits"] = VerifyLimits(
            **{_LIMIT_NAMES[name]: value for name, value in given["limits"].items()}
        )
    if "resumeFrom" in given:
        options["resume_from"] = given["resumeFrom"]

    progress: list[dict[str, Any]] = []
    call = asyncio.ensure_future(
        download_content(
            **options,
            **expected,
            target=Target(),
            on_progress=lambda step: progress.append(_progress_shown(step)),
            fetch_outbound=transport,
        )
    )
    calls.append(call)
    if given.get("cancelled") is True:
        call.cancel()

    error = ends.get("error")
    if error == "input":
        with pytest.raises(VerifierInputError) as refused:
            await call
        assert refused.value.field == _FIELD_NAMES[ends["field"]]
    elif error == "target":
        with pytest.raises(_TargetError) as failed:
            await call
        assert failed.value is target_error
    elif error == "judge":
        with pytest.raises(_JudgeError) as undecided:
            await call
        assert undecided.value is judge_error
    elif error == "cancel":
        with pytest.raises(asyncio.CancelledError):
            await call
        assert call.cancelled()
    else:
        result = await call
        assert _shown(result) == {
            name: value for name, value in ends.items() if name not in ("target", "progress")
        }
        # Every request that was made has its row, in order. A gateway that was
        # refused before a request has one too.
        requested = [request["url"] for request in asked]
        rows = [row.url for row in result.audit_trail if row.url in requested]
        assert rows[: len(requested)] == requested

    assert asked == [
        {"url": e["url"], **({"range": e["range"]} if "range" in e else {})} for e in exchanges
    ]
    held = ends["target"]
    assert bytes(memory.held) == (
        held.encode("utf-8") if isinstance(held, str) else b"".join(map(_bytes_of, held))
    )
    assert progress == ends["progress"]


@pytest.mark.parametrize("target_form", ["plain", "async"])
@pytest.mark.parametrize("vector", _FILE["vectors"], ids=lambda vector: vector["name"])
def test_download_vector(vector: dict[str, Any], target_form: str) -> None:
    asyncio.run(_replay(vector, target_form))
