"""The conformance command: what it prints and the exit code it ends with,
with the real verifier behind it. As a function it reads a scripted explorer;
as a program it is started the way a shell starts it, against a local server.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tomllib
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

import pytest

from cardanowall._crypto.hash import sha256
from cardanowall.conformance import run
from cardanowall.conformance.cli import main

from ._local_server import Exchange, start_server
from ._records import CarriedTx, ScriptedNetwork, carry, koios, network, tx_carrying, utf8

RECORDED = carry({"items": [{"hashes": {"sha2-256": sha256(utf8("exact bytes"))}}]})
BARE = tx_carrying(None)
GATEWAY = "https://koios.example/api/v1"
KOIOS_DEFAULT = "https://api.koios.rest/api/v1"


@dataclass
class Ran:
    code: int
    stdout: str
    stderr: str
    #: Every address the command asked, in order.
    asked: list[str]

    @property
    def report(self) -> dict[str, Any]:
        report: dict[str, Any] = json.loads(self.stdout)
        return report


def command(args: list[str], net: ScriptedNetwork | None = None) -> Ran:
    net = net if net is not None else network()
    out: list[str] = []
    err: list[str] = []
    code = asyncio.run(
        run(args, stdout=out.append, stderr=err.append, fetch_outbound=net.transport)
    )
    return Ran(code, "".join(out), "".join(err), net.asked)


# -- the exit code is the verdict --------------------------------------------------


def test_0_a_record_that_is_valid_with_its_report_as_json_on_standard_output() -> None:
    ran = command([RECORDED.tx_hash], network(koios(RECORDED)))
    assert ran.code == 0
    assert (ran.report["verdict"], ran.report["txHash"]) == ("valid", RECORDED.tx_hash)
    assert ran.stderr == ""


def test_1_a_transaction_that_carries_no_record() -> None:
    ran = command([BARE.tx_hash], network(koios(BARE)))
    assert (ran.code, ran.report["verdict"]) == (1, "failed")


def test_2_no_explorer_answered() -> None:
    ran = command([RECORDED.tx_hash])
    assert (ran.code, ran.report["verdict"]) == (2, "unverifiable")


def test_3_a_transaction_that_is_not_deep_enough_yet() -> None:
    ran = command([RECORDED.tx_hash], network(koios(RECORDED, 3)))
    assert (ran.code, ran.report["verdict"]) == (3, "pending")


# -- the flags reach the verifier --------------------------------------------------


def test_threshold_lowers_the_depth_a_transaction_needs() -> None:
    ran = command([RECORDED.tx_hash, "--threshold", "3", "--json"], network(koios(RECORDED, 3)))
    assert ran.code == 0


def test_gateway_names_the_explorers_that_are_asked_in_order() -> None:
    second = "https://second.example/api/v1"
    ran = command(
        [RECORDED.tx_hash, "--gateway", GATEWAY, "--gateway", second],
        network(koios(RECORDED, 50, second)),
    )
    assert ran.code == 0
    assert ran.asked == [
        f"{GATEWAY}/tx_cbor",
        f"{second}/tx_cbor",
        f"{second}/tx_info",
        f"{second}/tip",
    ]


# -- 4: the command itself failed --------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        pytest.param([], id="no transaction hash"),
        pytest.param(["not-a-hash"], id="a hash that is not 64 hexadecimal characters"),
        pytest.param(["--bogus", RECORDED.tx_hash], id="an unknown flag"),
        pytest.param([RECORDED.tx_hash, RECORDED.tx_hash], id="a second positional argument"),
        pytest.param(
            [RECORDED.tx_hash, "--threshold", "1.5"], id="a threshold that is not a whole number"
        ),
        pytest.param([RECORDED.tx_hash, "--threshold", "\u0663"], id="a threshold in other digits"),
        pytest.param(
            [RECORDED.tx_hash, "--threshold", "4294967296"],
            id="a threshold past what the verifier counts",
        ),
        pytest.param([RECORDED.tx_hash, "--gateway"], id="a flag without its value"),
        pytest.param(
            [RECORDED.tx_hash, "--gateway", "ftp://x.example"],
            id="a gateway that is not an http address",
        ),
    ],
)
def test_4_no_report_and_nothing_asked(args: list[str]) -> None:
    ran = command(args, network(koios(RECORDED), koios(RECORDED, base=KOIOS_DEFAULT)))
    assert ran.code == 4
    # The failure is said on standard error.
    assert ran.stdout == ""
    assert ran.stderr != ""
    assert ran.asked == []


def test_an_argument_that_is_named_in_the_message_is_quoted() -> None:
    ran = command(["--bo\u202egus\n"])
    assert ran.code == 4
    assert ran.stderr.startswith(
        'cardanowall-sdk-conformance: unknown flag: "--bo\\u{202e}gus\\u{a}"\n'
    )


# -- --help and --version ----------------------------------------------------------


@pytest.mark.parametrize("flag", ["--help", "-h", "--version", "-V"])
def test_help_and_version_print_to_standard_output_ask_nothing_and_exit_0(flag: str) -> None:
    ran = command([flag])
    assert ran.code == 0
    assert ran.stdout != ""
    assert ran.stderr == ""
    assert ran.asked == []


def test_version_names_the_version_of_the_package() -> None:
    manifest = tomllib.loads(
        (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert command(["--version"]).stdout == (
        f"cardanowall-sdk-conformance {manifest['project']['version']}\n"
    )


# -- the command as a program ------------------------------------------------------

# One explorer per case, told apart by the first segment of the path.
EXPLORERS: dict[str, tuple[CarriedTx, int]] = {"recorded": (RECORDED, 50), "shallow": (RECORDED, 3)}


async def explorer(exchange: Exchange) -> None:
    _, name, endpoint = exchange.path.split("/")
    served = EXPLORERS.get(name)
    rows: list[dict[str, Any]] | None = None
    if served is not None and endpoint == "tx_cbor":
        rows = [{"tx_hash": served[0].tx_hash, "cbor": served[0].tx_cbor.hex()}]
    elif served is not None and endpoint == "tx_info":
        rows = [
            {
                "tx_hash": served[0].tx_hash,
                "tx_timestamp": 1700000000,
                "absolute_slot": 99,
                "block_height": 1000,
            }
        ]
    elif served is not None and endpoint == "tip":
        rows = [{"block_height": 1000 + served[1] - 1}]
    if rows is None:
        await exchange.answer(b"", 500)
    else:
        await exchange.answer(json.dumps(rows).encode("utf-8"), 200)


async def start(*args: str) -> Ran:
    program = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "cardanowall.conformance",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await program.communicate()
    assert program.returncode is not None
    return Ran(program.returncode, stdout.decode("utf-8"), stderr.decode("utf-8"), [])


def test_the_program_prints_the_report_and_exits_with_the_verdict() -> None:
    async def main() -> None:
        server = await start_server(explorer)
        try:
            valid, pending = await asyncio.gather(
                start(RECORDED.tx_hash, "--gateway", f"{server.url}/recorded"),
                start(RECORDED.tx_hash, "--gateway", f"{server.url}/shallow"),
            )
        finally:
            await server.close()
        assert valid.stderr == ""
        assert (valid.code, valid.report["verdict"]) == (0, "valid")
        assert (valid.report["txHash"], valid.report["confirmationDepth"]) == (
            RECORDED.tx_hash,
            50,
        )
        assert (pending.code, pending.report["verdict"]) == (3, "pending")

    asyncio.run(main())


def test_the_program_exits_with_4_when_its_report_cannot_be_written() -> None:
    async def main() -> None:
        # Standard output is a pipe nobody reads from any more.
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            program = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "cardanowall.conformance",
                "--help",
                stdout=write_end,
                stderr=asyncio.subprocess.PIPE,
            )
        finally:
            os.close(write_end)
        _, stderr = await program.communicate()
        assert program.returncode == 4
        assert stderr.decode("utf-8").startswith("cardanowall-sdk-conformance: ")

    asyncio.run(main())


def test_the_command_an_installer_creates_starts_this_program() -> None:
    (script,) = entry_points(group="console_scripts", name="cardanowall-sdk-conformance")
    assert script.load() is main


def test_the_program_exits_with_4_and_no_report_when_it_cannot_run() -> None:
    ran = asyncio.run(start(RECORDED.tx_hash, "--bogus"))
    assert ran.code == 4
    assert ran.stdout == ""
    assert ran.stderr != ""
