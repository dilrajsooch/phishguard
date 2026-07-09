"""PhishGuard — offline phishing email header analyzer.

PhishGuard parses raw ``.eml`` (RFC 822) messages and flags spoofing and
phishing indicators from headers alone. It performs **zero network calls** —
all analysis is derived from the message headers themselves, making it safe
for use in air-gapped incident-response environments.

Public API
----------
The stable entry point is :func:`analyze_email`, which accepts raw ``bytes`` or
``str`` and returns a plain ``dict`` with the keys ``auth``, ``addresses``,
``received``, ``anomalies`` and ``risk``. See :func:`analyze_email` for the
exact shape of the returned structure.

Example
-------
>>> from phishguard import analyze_email
>>> result = analyze_email(raw_bytes)
>>> result["risk"]["level"]
'HIGH'
"""

from __future__ import annotations

from typing import Union

from phishguard.parser import PhishGuardError, load_message
from phishguard.auth import analyze_auth
from phishguard.spoofing import analyze_addresses
from phishguard.received import analyze_received
from phishguard.scoring import aggregate, build_indicators

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "analyze_email",
    "PhishGuardError",
]


def analyze_email(raw: Union[bytes, str]) -> dict:
    """Analyze a raw email message and return a structured result dict.

    This is the stable public API. It ties together every analysis module
    (authentication, address/spoofing, received-chain, anomaly and risk
    scoring) into a single deterministic call.

    Parameters
    ----------
    raw:
        The raw email content as ``bytes`` or ``str``. This should be the
        complete RFC 822 message including all headers.

    Returns
    -------
    dict
        A dictionary with the following top-level keys:

        ``auth``
            Result of :func:`phishguard.auth.analyze_auth` as a dict
            (SPF/DKIM/DMARC verdicts).
        ``addresses``
            Result of :func:`phishguard.spoofing.analyze_addresses` as a dict
            (From/Return-Path/Reply-To addresses and mismatch flags).
        ``received``
            Result of :func:`phishguard.received.analyze_received` as a dict
            (hop chain, hop count and transit delays).
        ``anomalies``
            A dict of header-anomaly findings (missing Message-ID, Date, etc.).
        ``risk``
            A dict with ``level`` (str), ``score`` (float) and ``reasons``
            (list of str) summarizing overall phishing risk.

    Raises
    ------
    PhishGuardError
        If the input is empty or cannot be parsed as an email message.
    """
    message = load_message(raw)

    auth_result = analyze_auth(message)
    address_result = analyze_addresses(message)
    received_result = analyze_received(message)

    indicators, anomalies = build_indicators(
        message=message,
        auth=auth_result,
        addresses=address_result,
        received=received_result,
    )
    risk = aggregate(indicators)

    return {
        "auth": auth_result.to_dict(),
        "addresses": address_result.to_dict(),
        "received": received_result.to_dict(),
        "anomalies": anomalies.to_dict(),
        "risk": risk.to_dict(),
    }
