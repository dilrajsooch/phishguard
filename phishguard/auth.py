"""Email authentication analysis (SPF / DKIM / DMARC).

Parses the ``Authentication-Results`` and ``Received-SPF`` headers to extract
per-mechanism verdicts. The parsing is intentionally tolerant: real-world
headers vary widely in spacing and ordering, and many messages are missing
some or all authentication headers.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from typing import Dict, List, Optional

# Verdicts that indicate authentication did NOT succeed.
FAILING_VERDICTS = frozenset({"fail", "hardfail", "permerror"})
SUSPICIOUS_VERDICTS = frozenset({"softfail", "neutral", "temperror"})

_MECHANISM_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)",
    re.IGNORECASE,
)
_RECEIVED_SPF_RE = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)


@dataclass
class AuthResult:
    """Structured SPF/DKIM/DMARC verdicts for a message.

    Attributes
    ----------
    spf, dkim, dmarc:
        The verdict string for each mechanism (e.g. ``"pass"``, ``"fail"``),
        or ``None`` if no verdict could be found.
    raw_authentication_results:
        The raw ``Authentication-Results`` header(s) as found, for reference.
    raw_received_spf:
        The raw ``Received-SPF`` header, if present.
    notes:
        Human-readable notes about what was (or was not) found.
    """

    spf: Optional[str] = None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None
    raw_authentication_results: List[str] = field(default_factory=list)
    raw_received_spf: Optional[str] = None
    notes: List[str] = field(default_factory=list)

    def verdict(self, mechanism: str) -> Optional[str]:
        """Return the verdict for ``"spf"``, ``"dkim"`` or ``"dmarc"``."""
        return getattr(self, mechanism.lower(), None)

    def is_failing(self, mechanism: str) -> bool:
        """Return ``True`` if the mechanism's verdict is an outright failure."""
        v = self.verdict(mechanism)
        return v in FAILING_VERDICTS

    def is_suspicious(self, mechanism: str) -> bool:
        """Return ``True`` if the verdict is soft/neutral/temp (weak but not pass)."""
        v = self.verdict(mechanism)
        return v in SUSPICIOUS_VERDICTS

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this result."""
        return asdict(self)


def parse_authentication_results(value: str) -> Dict[str, str]:
    """Parse an ``Authentication-Results`` header value into verdicts.

    Parameters
    ----------
    value:
        The raw header value, e.g.
        ``"mx.example.com; spf=pass smtp.mailfrom=acme.com; dkim=fail; dmarc=fail"``.

    Returns
    -------
    Dict[str, str]
        A mapping with any of the keys ``"spf"``, ``"dkim"``, ``"dmarc"`` to
        their (lowercased) verdict tokens. Unknown verdict tokens are kept as
        found so callers can still inspect them.
    """
    verdicts: Dict[str, str] = {}
    if not value:
        return verdicts
    for match in _MECHANISM_RE.finditer(value):
        mechanism = match.group(1).lower()
        verdict = match.group(2).lower()
        # First verdict wins for each mechanism (topmost/most-recent authserv).
        verdicts.setdefault(mechanism, verdict)
    return verdicts


def parse_received_spf(value: str) -> Optional[str]:
    """Parse a ``Received-SPF`` header value into a single verdict token.

    Parameters
    ----------
    value:
        The raw header value, e.g. ``"Fail (domain does not designate ...)"``.

    Returns
    -------
    Optional[str]
        The lowercased verdict token (first word), or ``None`` if empty.
    """
    if not value:
        return None
    match = _RECEIVED_SPF_RE.match(value.strip())
    if not match:
        return None
    return match.group(1).lower()


def analyze_auth(message: EmailMessage) -> AuthResult:
    """Extract SPF/DKIM/DMARC verdicts from a parsed message.

    Multiple ``Authentication-Results`` headers may be present (one per relay
    that performed checks); all are inspected, with the first verdict found per
    mechanism taking precedence. ``Received-SPF`` is used as a fallback source
    for the SPF verdict when ``Authentication-Results`` lacks one.

    Parameters
    ----------
    message:
        The parsed email message.

    Returns
    -------
    AuthResult
        The collected verdicts and supporting raw headers.
    """
    result = AuthResult()

    ar_headers = [str(v) for v in message.get_all("Authentication-Results", [])]
    result.raw_authentication_results = [h.strip() for h in ar_headers]

    for header in ar_headers:
        for mechanism, verdict in parse_authentication_results(header).items():
            if getattr(result, mechanism, None) is None:
                setattr(result, mechanism, verdict)

    received_spf = message.get("Received-SPF")
    if received_spf is not None:
        result.raw_received_spf = str(received_spf).strip()
        spf_verdict = parse_received_spf(result.raw_received_spf)
        if result.spf is None and spf_verdict is not None:
            result.spf = spf_verdict
            result.notes.append("SPF verdict taken from Received-SPF header.")

    for mechanism in ("spf", "dkim", "dmarc"):
        if getattr(result, mechanism) is None:
            result.notes.append(f"No {mechanism.upper()} result present.")

    return result
