"""Module entry point so PhishGuard runs via ``python -m phishguard``.

Delegates to :func:`phishguard.cli.main` and forwards its exit code to the
interpreter.
"""

from __future__ import annotations

import sys

from phishguard.cli import main

if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
