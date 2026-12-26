"""The executable of the conformance command: ``python -m
cardanowall.conformance``, and the ``cardanowall-sdk-conformance`` script an
installer creates."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
