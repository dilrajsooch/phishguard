"""Low-level email loading and address/domain extraction helpers.

This module wraps the stdlib :mod:`email` package to turn raw ``bytes`` or
``str`` into a parsed :class:`email.message.EmailMessage` and provides small,
pure helper functions for pulling apart addresses and domains. Everything here
is deterministic and free of side effects so it is trivial to unit test.
"""

from __future__ import annotations

from email import message_from_bytes
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import default as default_policy
from email.utils import getaddresses, parseaddr
from typing import List, Optional, Tuple, Union


class PhishGuardError(Exception):
    """Raised when input cannot be loaded or parsed as an email message."""


# Reject absurdly large inputs before handing them to the email parser, to
# avoid pathological memory use / OOM on hostile or accidental huge files.
# Real email headers are tiny; 25 MB is generously above any legitimate .eml.
MAX_INPUT_BYTES = 25 * 1024 * 1024


def load_message(raw: Union[bytes, str]) -> EmailMessage:
    """Parse raw email content into an :class:`~email.message.EmailMessage`.

    Parameters
    ----------
    raw:
        Raw RFC 822 content as ``bytes`` or ``str``.

    Returns
    -------
    email.message.EmailMessage
        The parsed message using :data:`email.policy.default`.

    Raises
    ------
    PhishGuardError
        If ``raw`` is empty or cannot be parsed into a message with headers.
    """
    if raw is None:
        raise PhishGuardError("No email content provided (input was None).")

    if isinstance(raw, str):
        data = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:  # pragma: no cover - defensive
        raise PhishGuardError(
            f"Unsupported input type: {type(raw).__name__}; expected bytes or str."
        )

    if not data.strip():
        raise PhishGuardError("Email content is empty.")

    if len(data) > MAX_INPUT_BYTES:
        raise PhishGuardError(
            f"Email content too large ({len(data)} bytes); "
            f"limit is {MAX_INPUT_BYTES} bytes."
        )

    # NOTE (P2-6, documented limitation): PhishGuard analyzes headers only and
    # does not inspect MIME bodies/attachments; body-based phishing signals
    # (malicious links, lookalike HTML, attachment payloads) are out of scope.

    try:
        message = message_from_bytes(data, policy=default_policy)
    except Exception as exc:  # noqa: BLE001 - surface any parser failure cleanly
        raise PhishGuardError(f"Failed to parse email: {exc}") from exc

    if not isinstance(message, EmailMessage):  # pragma: no cover - policy guarantee
        raise PhishGuardError("Parsed object is not an EmailMessage.")

    # A message with no headers at all is almost certainly malformed input.
    if not message.keys():
        raise PhishGuardError("Parsed message contains no headers.")

    return message


def get_header(message: EmailMessage, name: str) -> Optional[str]:
    """Return the raw value of a header as ``str``, or ``None`` if absent.

    Parameters
    ----------
    message:
        The parsed email message.
    name:
        The header name (case-insensitive), e.g. ``"From"``.

    Returns
    -------
    Optional[str]
        The header value stripped of surrounding whitespace, or ``None``.
    """
    value = message.get(name)
    if value is None:
        return None
    return str(value).strip()


def parse_address(value: Optional[str]) -> Tuple[str, str]:
    """Split a single address header into ``(display_name, email_addr)``.

    Parameters
    ----------
    value:
        A raw address header value, e.g. ``'"Acme" <billing@acme.com>'``.

    Returns
    -------
    Tuple[str, str]
        ``(display_name, email_addr)``. Missing pieces come back as ``""``.
    """
    if not value:
        return ("", "")
    display, addr = parseaddr(value)
    return (display.strip(), addr.strip().lower())


def parse_addresses(value: Optional[str]) -> List[Tuple[str, str]]:
    """Split a header that may contain multiple addresses.

    Parameters
    ----------
    value:
        A raw header value that may contain a comma-separated address list.

    Returns
    -------
    List[Tuple[str, str]]
        A list of ``(display_name, email_addr)`` tuples.
    """
    if not value:
        return []
    return [
        (display.strip(), addr.strip().lower())
        for display, addr in getaddresses([value])
        if display or addr
    ]


def domain_of(email_addr: Optional[str]) -> str:
    """Return the lowercased domain portion of an email address.

    Parameters
    ----------
    email_addr:
        An email address such as ``"user@sub.example.com"``.

    Returns
    -------
    str
        The domain (``"sub.example.com"``) or ``""`` if none can be found.
    """
    if not email_addr or "@" not in email_addr:
        return ""
    return email_addr.rsplit("@", 1)[1].strip().lower().strip("<>[] ")


def registered_domain(domain: str) -> str:
    """Return a best-effort registrable domain (last two labels).

    This is a heuristic that avoids a public-suffix dependency (stdlib only).
    It returns the final two DNS labels, which is correct for the common
    ``example.com`` case and good enough for alignment comparisons.

    Parameters
    ----------
    domain:
        A DNS domain such as ``"mail.corp.example.com"``.

    Returns
    -------
    str
        The last two labels (``"example.com"``) or the input if it has fewer.
    """
    domain = (domain or "").strip().lower().strip(".")
    if not domain:
        return ""
    labels = domain.split(".")
    if len(labels) <= 2:
        return domain
    return ".".join(labels[-2:])


def domains_aligned(domain_a: str, domain_b: str) -> bool:
    """Return ``True`` if two domains share the same registrable domain.

    Empty inputs are treated as *not* aligned so that a missing domain never
    silently passes an alignment check.

    Parameters
    ----------
    domain_a, domain_b:
        Domains to compare.

    Returns
    -------
    bool
        Whether the two domains are organizationally aligned.
    """
    if not domain_a or not domain_b:
        return False
    return registered_domain(domain_a) == registered_domain(domain_b)


def format_address(display: str, addr: str) -> str:
    """Render a display name + address back into a readable string.

    Parameters
    ----------
    display:
        The display name (may be empty).
    addr:
        The email address (may be empty).

    Returns
    -------
    str
        A human-readable representation, e.g. ``'Acme <billing@acme.com>'``.
    """
    if display and addr:
        try:
            return str(Address(display_name=display, addr_spec=addr))
        except (ValueError, IndexError):
            return f"{display} <{addr}>"
    return addr or display or ""
