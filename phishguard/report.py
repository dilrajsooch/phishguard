"""Rendering of analysis results as human-readable text or JSON.

Both renderers accept the plain ``dict`` produced by
:func:`phishguard.analyze_email` so the report layer stays decoupled from the
internal dataclasses.
"""

from __future__ import annotations

import json
from typing import Dict

_LEVEL_BANNER = {
    "LOW": "LOW",
    "MEDIUM": "MEDIUM",
    "HIGH": "HIGH",
    "CRITICAL": "CRITICAL",
}


def render_json(result: Dict, *, indent: int = 2) -> str:
    """Render the analysis result as a single JSON object string.

    Parameters
    ----------
    result:
        The dict returned by :func:`phishguard.analyze_email`.
    indent:
        JSON indentation. Pass ``None`` for compact output.

    Returns
    -------
    str
        A JSON document representing the full result.
    """
    return json.dumps(result, indent=indent, sort_keys=True, default=str)


def _section(title: str) -> str:
    """Return a formatted section header line."""
    return f"\n{title}\n{'-' * len(title)}"


def render_text(result: Dict, *, verbose: bool = False) -> str:
    """Render the analysis result as a clean plain-text report.

    Parameters
    ----------
    result:
        The dict returned by :func:`phishguard.analyze_email`.
    verbose:
        When ``True``, include the full received-hop table and raw auth headers.

    Returns
    -------
    str
        A multi-line report suitable for a terminal.
    """
    risk = result.get("risk", {})
    auth = result.get("auth", {})
    addresses = result.get("addresses", {})
    received = result.get("received", {})
    anomalies = result.get("anomalies", {})

    lines = []
    lines.append("=" * 60)
    lines.append("PhishGuard — Email Header Analysis Report")
    lines.append("=" * 60)

    level = risk.get("level", "LOW")
    score = risk.get("score", 0.0)
    lines.append(f"RISK LEVEL : {_LEVEL_BANNER.get(level, level)}")
    lines.append(f"RISK SCORE : {score}")

    lines.append(_section("Reasons"))
    for reason in risk.get("reasons", []):
        lines.append(f"  * {reason}")

    lines.append(_section("Authentication"))
    lines.append(f"  SPF   : {auth.get('spf') or 'none'}")
    lines.append(f"  DKIM  : {auth.get('dkim') or 'none'}")
    lines.append(f"  DMARC : {auth.get('dmarc') or 'none'}")

    lines.append(_section("Addresses"))
    lines.append(f"  From        : {addresses.get('from_addr') or '(none)'}"
                 f"  [{addresses.get('from_domain') or '?'}]")
    if addresses.get("from_display"):
        lines.append(f"  Display     : {addresses.get('from_display')}")
    lines.append(f"  Return-Path : {addresses.get('return_path_addr') or '(none)'}")
    lines.append(f"  Reply-To    : {addresses.get('reply_to_addr') or '(none)'}")
    lines.append(
        f"  From/Return-Path mismatch : "
        f"{'YES' if addresses.get('from_returnpath_mismatch') else 'no'}"
    )
    lines.append(
        f"  Reply-To divergence       : "
        f"{'YES' if addresses.get('reply_to_divergence') else 'no'}"
    )
    if addresses.get("display_name_issues"):
        for issue in addresses["display_name_issues"]:
            lines.append(f"  ! {issue}")

    lines.append(_section("Received Chain"))
    lines.append(f"  Hop count : {received.get('hop_count', 0)}")
    chain = received.get("host_chain", [])
    if chain:
        lines.append(f"  Path      : {' -> '.join(chain)}")
    for note in received.get("notes", []):
        lines.append(f"  ! {note}")
    if verbose and received.get("hops"):
        lines.append("  Hops:")
        for hop in received["hops"]:
            delay = hop.get("delay_seconds")
            delay_txt = f"{delay:.0f}s" if isinstance(delay, (int, float)) else "-"
            lines.append(
                f"    [{hop.get('index')}] from={hop.get('from_host') or '-'} "
                f"by={hop.get('by_host') or '-'} delay={delay_txt}"
            )

    lines.append(_section("Header Anomalies"))
    if anomalies.get("notes"):
        for note in anomalies["notes"]:
            lines.append(f"  ! {note}")
    else:
        lines.append("  (none)")

    if verbose and auth.get("raw_authentication_results"):
        lines.append(_section("Raw Authentication-Results"))
        for raw in auth["raw_authentication_results"]:
            lines.append(f"  {raw}")

    lines.append("")
    return "\n".join(lines)
