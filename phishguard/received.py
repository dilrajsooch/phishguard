"""Received-chain parsing: relay hosts, hop count and transit delays.

The ``Received:`` headers form a stack — the topmost header is the last relay
to touch the message (closest to the recipient) and the bottommost is the first
(closest to the sender). This module normalizes that chain into a list of hops
ordered sender→recipient and computes inter-hop transit delays where the
embedded timestamps parse.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parsedate_to_datetime
from typing import Dict, List, Optional

# A very large hop count suggests convoluted/obfuscated routing.
ABNORMAL_HOP_COUNT = 8
# Delays outside this window (seconds) are treated as anomalous. Negative
# delays imply clock skew or forged timestamps; huge delays imply spooling or
# fabricated headers. One day = 86400s.
MAX_REASONABLE_DELAY = 86400
MIN_REASONABLE_DELAY = -60  # allow small clock skew

_FROM_RE = re.compile(r"\bfrom\s+([^\s;()]+)", re.IGNORECASE)
_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)


@dataclass
class Hop:
    """A single relay hop parsed from one ``Received`` header.

    Attributes
    ----------
    index:
        Position in sender→recipient order (0 = first/originating relay).
    from_host:
        The host claimed in the ``from`` clause, if any.
    by_host:
        The receiving host in the ``by`` clause, if any.
    timestamp_raw:
        The raw timestamp text after the final ``;`` in the header.
    timestamp:
        ISO-8601 string of the parsed timestamp, or ``None`` if unparsable.
    delay_seconds:
        Seconds elapsed since the previous (earlier) hop, or ``None``.
    raw:
        The full raw ``Received`` header value.
    """

    index: int
    from_host: Optional[str] = None
    by_host: Optional[str] = None
    timestamp_raw: Optional[str] = None
    timestamp: Optional[str] = None
    delay_seconds: Optional[float] = None
    raw: str = ""

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this hop."""
        return asdict(self)


@dataclass
class ReceivedResult:
    """Structured view of the Received chain.

    Attributes
    ----------
    hops:
        Hops ordered sender→recipient.
    hop_count:
        Number of Received headers found.
    host_chain:
        Convenience list of ``by`` hosts (falling back to ``from``) in order.
    abnormal_hop_count:
        ``True`` when ``hop_count`` exceeds :data:`ABNORMAL_HOP_COUNT`.
    has_bad_delay:
        ``True`` when any hop has a negative or implausibly large delay.
    notes:
        Human-readable notes about anomalies found.
    """

    hops: List[Hop] = field(default_factory=list)
    hop_count: int = 0
    host_chain: List[str] = field(default_factory=list)
    abnormal_hop_count: bool = False
    has_bad_delay: bool = False
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this result."""
        data = asdict(self)
        data["hops"] = [hop.to_dict() for hop in self.hops]
        return data


def _parse_timestamp(raw_header: str) -> Optional[datetime]:
    """Parse the trailing timestamp of a Received header, if present."""
    if ";" not in raw_header:
        return None
    ts_text = raw_header.rsplit(";", 1)[1].strip()
    if not ts_text:
        return None
    try:
        dt = parsedate_to_datetime(ts_text)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    # ``email.utils.parsedate_to_datetime`` returns a *naive* datetime for the
    # "-0000" ("unknown zone") case and a tz-aware one for numeric offsets.
    # Normalize everything to tz-aware UTC so downstream subtraction never mixes
    # naive and aware datetimes (which raises TypeError).
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def extract_hops(message: EmailMessage) -> List[Hop]:
    """Parse all ``Received`` headers into an ordered list of hops.

    The returned list is ordered sender→recipient (i.e. the reverse of header
    order, since Received headers are prepended). Timestamps are parsed and
    inter-hop delays computed where possible.

    Parameters
    ----------
    message:
        The parsed email message.

    Returns
    -------
    List[Hop]
        Hops in sender→recipient order, with delays populated.
    """
    raw_headers = [str(v) for v in message.get_all("Received", [])]
    # Header order is recipient→sender; reverse for chronological order.
    ordered = list(reversed(raw_headers))

    hops: List[Hop] = []
    previous_dt: Optional[datetime] = None
    for index, raw in enumerate(ordered):
        collapsed = " ".join(raw.split())
        from_match = _FROM_RE.search(collapsed)
        by_match = _BY_RE.search(collapsed)
        dt = _parse_timestamp(collapsed)

        hop = Hop(
            index=index,
            from_host=from_match.group(1).strip("[]();,") if from_match else None,
            by_host=by_match.group(1).strip("[]();,") if by_match else None,
            timestamp_raw=collapsed.rsplit(";", 1)[1].strip()
            if ";" in collapsed
            else None,
            timestamp=dt.isoformat() if dt else None,
            raw=collapsed,
        )

        if dt is not None and previous_dt is not None:
            # Defensive: both are normalized to tz-aware UTC above, but never
            # let a stray timestamp-arithmetic error escape analyze_email.
            try:
                hop.delay_seconds = (dt - previous_dt).total_seconds()
            except (TypeError, ValueError, OverflowError):
                hop.delay_seconds = None
        if dt is not None:
            previous_dt = dt

        hops.append(hop)

    return hops


def analyze_received(message: EmailMessage) -> ReceivedResult:
    """Build a :class:`ReceivedResult` from a parsed message.

    Parameters
    ----------
    message:
        The parsed email message.

    Returns
    -------
    ReceivedResult
        Hop list, host chain and anomaly flags.
    """
    hops = extract_hops(message)
    result = ReceivedResult(hops=hops, hop_count=len(hops))

    result.host_chain = [
        (hop.by_host or hop.from_host or "?") for hop in hops
    ]

    if result.hop_count > ABNORMAL_HOP_COUNT:
        result.abnormal_hop_count = True
        result.notes.append(
            f"Unusually long relay chain: {result.hop_count} hops "
            f"(threshold {ABNORMAL_HOP_COUNT})."
        )

    for hop in hops:
        if hop.delay_seconds is None:
            continue
        if hop.delay_seconds < MIN_REASONABLE_DELAY:
            result.has_bad_delay = True
            result.notes.append(
                f"Negative transit delay at hop {hop.index} "
                f"({hop.delay_seconds:.0f}s): possible forged/clock-skewed timestamp."
            )
        elif hop.delay_seconds > MAX_REASONABLE_DELAY:
            result.has_bad_delay = True
            result.notes.append(
                f"Implausibly large transit delay at hop {hop.index} "
                f"({hop.delay_seconds:.0f}s)."
            )

    if result.hop_count == 0:
        result.notes.append("No Received headers found (unusual for delivered mail).")

    return result
