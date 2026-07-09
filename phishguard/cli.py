"""Command-line interface for PhishGuard.

Provides the ``phishguard analyze <file.eml>`` subcommand with ``--json`` and
``--verbose`` options. A path of ``-`` reads the raw email from standard input.
Exit codes: ``0`` on success, ``2`` on file/parse errors, ``1`` on unexpected
errors.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from phishguard import __version__, analyze_email
from phishguard.parser import PhishGuardError
from phishguard.report import render_json, render_text

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INPUT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser.

    Returns
    -------
    argparse.ArgumentParser
        The configured parser with the ``analyze`` subcommand.
    """
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description=(
            "Offline phishing email header analyzer. Parses a raw .eml file and "
            "flags spoofing/phishing indicators from headers alone. No network."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    analyze = subparsers.add_parser(
        "analyze",
        help="Analyze a raw .eml file (use '-' to read from stdin).",
        description="Analyze a raw .eml file and report phishing indicators.",
    )
    analyze.add_argument(
        "file",
        metavar="FILE",
        help="Path to a raw .eml file, or '-' to read from stdin.",
    )
    analyze.add_argument(
        "--json",
        action="store_true",
        help="Emit a single machine-readable JSON object instead of text.",
    )
    analyze.add_argument(
        "--verbose",
        action="store_true",
        help="Include the full received-hop table and raw auth headers.",
    )

    return parser


def _read_input(path: str) -> bytes:
    """Read raw email bytes from a file path or stdin (``-``).

    Parameters
    ----------
    path:
        A filesystem path, or ``"-"`` for standard input.

    Returns
    -------
    bytes
        The raw email content.

    Raises
    ------
    PhishGuardError
        If the file cannot be read.
    """
    if path == "-":
        return sys.stdin.buffer.read()
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as exc:
        raise PhishGuardError(f"Could not read '{path}': {exc}") from exc


def run_analyze(args: argparse.Namespace) -> int:
    """Execute the ``analyze`` subcommand.

    Parameters
    ----------
    args:
        Parsed CLI arguments.

    Returns
    -------
    int
        Process exit code.
    """
    try:
        raw = _read_input(args.file)
        result = analyze_email(raw)
    except PhishGuardError as exc:
        print(f"phishguard: error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.json:
        print(render_json(result))
    else:
        print(render_text(result, verbose=args.verbose))
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    """Program entry point.

    Parameters
    ----------
    argv:
        Optional argument list (defaults to ``sys.argv[1:]``).

    Returns
    -------
    int
        Process exit code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return run_analyze(args)

    parser.print_help(sys.stderr)
    return EXIT_INPUT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
