"""Address-mismatch and display-name spoofing detection.

Compares the ``From``, ``Return-Path`` and ``Reply-To`` headers to surface the
classic spoofing tells: an envelope sender (Return-Path) whose domain differs
from the author (From), a Reply-To pointing at an unrelated domain, and display
names crafted to impersonate a trusted brand.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from typing import Dict, List, Optional

from phishguard.parser import (
    domain_of,
    domains_aligned,
    get_header,
    parse_address,
    parse_addresses,
)

# Well-known brand keywords whose appearance in a display name warrants a
# domain-alignment check. Kept small and offline; extendable by callers.
BRAND_KEYWORDS = {
    "paypal": "paypal.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "office365": "microsoft.com",
    "amazon": "amazon.com",
    "google": "google.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "docusign": "docusign.com",
    "dropbox": "dropbox.com",
    "linkedin": "linkedin.com",
    "irs": "irs.gov",
    "usps": "usps.com",
}

_EMAIL_IN_TEXT_RE = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")


@dataclass
class AddressResult:
    """Structured address comparison and spoofing findings.

    Attributes
    ----------
    from_display, from_addr, from_domain:
        The parsed ``From`` header display name, address and domain.
    return_path_addr, return_path_domain:
        The parsed ``Return-Path`` (envelope) address and domain.
    reply_to_addr, reply_to_domain:
        The parsed ``Reply-To`` address and domain (first address if several).
    from_returnpath_mismatch:
        ``True`` when From and Return-Path domains are not aligned.
    reply_to_divergence:
        ``True`` when Reply-To domain diverges from the From domain.
    display_name_spoof:
        ``True`` when the display name embeds an address or impersonates a brand.
    display_name_issues:
        Human-readable descriptions of each display-name problem found.
    """

    from_display: str = ""
    from_addr: str = ""
    from_domain: str = ""
    return_path_addr: str = ""
    return_path_domain: str = ""
    reply_to_addr: str = ""
    reply_to_domain: str = ""
    from_returnpath_mismatch: bool = False
    reply_to_divergence: bool = False
    display_name_spoof: bool = False
    display_name_issues: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this result."""
        return asdict(self)


def detect_display_name_spoof(
    display: str, from_domain: str
) -> List[str]:
    """Return a list of display-name spoofing issues (empty if clean).

    Two independent checks are performed:

    1. **Embedded address** — a display name that itself contains an email
       address (e.g. ``"support@paypal.com <attacker@evil.ru>"``) is a common
       trick to make clients render a trusted-looking address.
    2. **Brand impersonation** — a display name mentioning a known brand whose
       registrable domain does not match the actual From domain.

    Parameters
    ----------
    display:
        The From display name.
    from_domain:
        The domain of the actual From address.

    Returns
    -------
    List[str]
        Descriptions of any issues detected.
    """
    issues: List[str] = []
    if not display:
        return issues

    embedded = _EMAIL_IN_TEXT_RE.search(display)
    if embedded:
        embedded_domain = domain_of(embedded.group(0))
        if embedded_domain and not domains_aligned(embedded_domain, from_domain):
            issues.append(
                f"Display name embeds an address ({embedded.group(0)}) whose "
                f"domain differs from the sending domain ({from_domain or 'unknown'})."
            )

    lowered = display.lower()
    for keyword, brand_domain in BRAND_KEYWORDS.items():
        # Word-boundary match so short brand tokens don't collide with unrelated
        # words: substring matching would flag "chase" inside "Purchase" and
        # "irs" inside "First". ``\b`` anchors the keyword to token edges.
        if re.search(r"\b" + re.escape(keyword) + r"\b", lowered):
            if from_domain and not domains_aligned(from_domain, brand_domain):
                issues.append(
                    f"Display name references brand '{keyword}' but sending "
                    f"domain is '{from_domain}', not '{brand_domain}'."
                )
            break

    return issues


def analyze_addresses(message: EmailMessage) -> AddressResult:
    """Compare From / Return-Path / Reply-To and detect spoofing.

    Parameters
    ----------
    message:
        The parsed email message.

    Returns
    -------
    AddressResult
        The parsed addresses plus mismatch and spoofing flags.
    """
    result = AddressResult()

    from_display, from_addr = parse_address(get_header(message, "From"))
    result.from_display = from_display
    result.from_addr = from_addr
    result.from_domain = domain_of(from_addr)

    _, rp_addr = parse_address(get_header(message, "Return-Path"))
    result.return_path_addr = rp_addr
    result.return_path_domain = domain_of(rp_addr)

    reply_to = parse_addresses(get_header(message, "Reply-To"))
    if reply_to:
        result.reply_to_addr = reply_to[0][1]
        result.reply_to_domain = domain_of(reply_to[0][1])

    # From-vs-Return-Path mismatch (only meaningful when both present).
    if result.from_domain and result.return_path_domain:
        result.from_returnpath_mismatch = not domains_aligned(
            result.from_domain, result.return_path_domain
        )

    # Reply-To divergence (only when a Reply-To is present and differs).
    if result.from_domain and result.reply_to_domain:
        result.reply_to_divergence = not domains_aligned(
            result.from_domain, result.reply_to_domain
        )

    issues = detect_display_name_spoof(result.from_display, result.from_domain)
    result.display_name_issues = issues
    result.display_name_spoof = bool(issues)

    return result
