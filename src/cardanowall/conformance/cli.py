"""The conformance command: one transaction through the standalone verifier,
its report as JSON on standard output, its verdict as the exit code.

  0 = valid, 1 = failed, 2 = unverifiable, 3 = pending,
  4 = the command itself failed: arguments it cannot use, or a run that
      ended without a report. Never a statement about a record.

This module only holds functions; the executable is ``__main__``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib.metadata import version
from typing import Final

from cardanowall.fetch.transport import FetchOutbound
from cardanowall.poe_standard.quote import quote_for_message
from cardanowall.verifier import VerifyTxInput, verify_report_to_dict, verify_tx
from cardanowall.verifier.content import failure_text

NAME: Final = "cardanowall-sdk-conformance"

# The distribution this command ships in: its version is the command's.
_DISTRIBUTION: Final = "cardanowall-sdk"

_WHOLE_NUMBER: Final = re.compile(r"[0-9]+")

USAGE: Final = f"""Usage: {NAME} <tx-hash> [--gateway <url>] [--threshold <n>] [--json]
       {NAME} --version
       {NAME} --help

Runs the standalone Label 309 verifier against one Cardano transaction and
prints its report as JSON.

  --gateway <url>   A Koios-compatible explorer to ask; repeat it to ask
                    several in order. Default: the public Koios endpoint.
  --threshold <n>   Blocks the transaction must be deep. Default 15.

Exit codes:
  0 = valid, 1 = failed, 2 = unverifiable, 3 = pending,
  4 = the command itself failed (arguments, or a run without a report)."""


@dataclass(frozen=True)
class _ParsedArgs:
    tx_hash: str | None
    gateways: tuple[str, ...]
    threshold: int | None
    show_help: bool
    show_version: bool
    error: str | None


def _parse_args(args: Sequence[str]) -> _ParsedArgs:
    tx_hash: str | None = None
    gateways: list[str] = []
    threshold: int | None = None
    show_help = False
    show_version = False
    error: str | None = None

    rest = iter(args)
    for arg in rest:
        if arg in ("--help", "-h"):
            show_help = True
        elif arg in ("--version", "-V"):
            show_version = True
        elif arg == "--json":
            # The report is always JSON; the flag is accepted for scripts that
            # pass it.
            pass
        elif arg == "--gateway":
            gateway = next(rest, None)
            if gateway is None:
                error = "--gateway requires a value"
                break
            gateways.append(gateway)
        elif arg == "--threshold":
            blocks = next(rest, None)
            if blocks is None or _WHOLE_NUMBER.fullmatch(blocks) is None:
                error = "--threshold requires a non-negative integer"
                break
            threshold = int(blocks)
        elif arg.startswith("-"):
            error = f"unknown flag: {quote_for_message(arg)}"
            break
        elif tx_hash is None:
            tx_hash = arg
        else:
            error = f"unexpected positional argument: {quote_for_message(arg)}"
            break

    return _ParsedArgs(
        tx_hash=tx_hash,
        gateways=tuple(gateways),
        threshold=threshold,
        show_help=show_help,
        show_version=show_version,
        error=error,
    )


async def run(
    args: Sequence[str],
    *,
    stdout: Callable[[str], object],
    stderr: Callable[[str], object],
    fetch_outbound: FetchOutbound | None = None,
) -> int:
    """Run the command with ``args`` (without the program name) and return
    its exit code. ``stdout`` and ``stderr`` take what it writes;
    ``fetch_outbound`` is a transport to use instead of the SDK's own."""
    parsed = _parse_args(args)
    if parsed.show_help:
        stdout(USAGE + "\n")
        return 0
    if parsed.show_version:
        stdout(f"{NAME} {version(_DISTRIBUTION)}\n")
        return 0
    usage_error = parsed.error or (None if parsed.tx_hash is not None else "<tx-hash> is required")
    if usage_error is not None or parsed.tx_hash is None:
        stderr(f"{NAME}: {usage_error}\n{USAGE}\n")
        return 4

    try:
        report = await verify_tx(
            VerifyTxInput(
                tx_hash=parsed.tx_hash,
                cardano_gateway_chain=parsed.gateways or None,
                confirmation_depth_threshold=parsed.threshold,
                fetch_outbound=fetch_outbound,
            )
        )
        printed = json.dumps(verify_report_to_dict(report), indent=2)
    except Exception as error:
        # A run that raises has no report: an argument the verifier cannot
        # work with, or a failure of the host. Neither says anything about a
        # record.
        stderr(f"{NAME}: {failure_text(error)}\n")
        return 4
    stdout(printed + "\n")
    return int(report.exit_code)


def _give_up_standard_output() -> None:
    """Point standard output nowhere. What it could not take is still held
    for it, and the interpreter writes that out when it ends: a second
    failure there would put its own exit code in the place of this one."""
    with contextlib.suppress(Exception):
        nowhere = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nowhere, sys.stdout.fileno())
        os.close(nowhere)


def main() -> int:
    """The command as the operating system starts it."""
    try:
        code = asyncio.run(run(sys.argv[1:], stdout=sys.stdout.write, stderr=sys.stderr.write))
        # The report may still be on its way into a pipe or a file, and the
        # exit code speaks of a report only when that is out.
        sys.stdout.flush()
    except Exception as error:
        _give_up_standard_output()
        with contextlib.suppress(Exception):
            sys.stderr.write(f"{NAME}: {failure_text(error)}\n")
        return 4
    return code


__all__ = ["NAME", "USAGE", "main", "run"]
