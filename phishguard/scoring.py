"""Header-anomaly detection, indicator weighting and risk aggregation.

This module turns the per-domain analysis results (auth, addresses, received)
plus a handful of header anomalies into a flat list of weighted
:class:`Indicator` objects, then aggregates them into a single
:class:`RiskResult` with a level, numeric score and human-readable reasons.

The weighting is deliberately simple and transparent so that a reviewer can
trace exactly why a message scored the way it did.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from typing import Dict, List, Tuple

from phishguard.auth import AuthResult
from phishguard.parser import domain_of, domains_aligned, get_header, parse_address
from phishguard.received import ReceivedResult
from phishguard.spoofing import AddressResult

# Common bulk / suspicious X-Mailer signatures (lowercased substrings).
SUSPICIOUS_MAILERS = (
    "phpmailer",
    "mass mailer",
    "bulk mailer",
    "the bat!",
    "x-php",
    "sendblaster",
    "atomic mail",
)

# Score thresholds mapping the aggregate score onto a risk level.
LEVEL_THRESHOLDS: Tuple[Tuple[float, str], ...] = (
    (0.0, "LOW"),
    (3.0, "MEDIUM"),
    (6.0, "HIGH"),
    (9.0, "CRITICAL"),
)


@dataclass
class Indicator:
    """A single weighted phishing indicator.

    Attributes
    ----------
    key:
        Stable machine identifier (e.g. ``"spf_fail"``).
    weight:
        Positive contribution to the risk score.
    description:
        Human-readable explanation shown in reports.
    """

    key: str
    weight: float
    description: str

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this indicator."""
        return asdict(self)


@dataclass
class Anomalies:
    """Structured header-anomaly findings.

    Attributes
    ----------
    missing_message_id:
        ``True`` if no ``Message-ID`` header is present.
    message_id_domain_mismatch:
        ``True`` if the Message-ID domain is not aligned with the From domain.
    missing_date:
        ``True`` if no ``Date`` header is present.
    suspicious_date:
        ``True`` if the ``Date`` header is present but unparsable.
    suspicious_mailer:
        ``True`` if the ``X-Mailer`` matches a known bulk/suspicious signature.
    message_id_domain:
        The parsed domain of the Message-ID, for reference.
    mailer:
        The raw ``X-Mailer`` value, if any.
    notes:
        Human-readable descriptions of each anomaly found.
    """

    missing_message_id: bool = False
    message_id_domain_mismatch: bool = False
    missing_date: bool = False
    suspicious_date: bool = False
    suspicious_mailer: bool = False
    message_id_domain: str = ""
    mailer: str = ""
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this result."""
        return asdict(self)


@dataclass
class RiskResult:
    """Aggregated risk verdict.

    Attributes
    ----------
    level:
        One of ``"LOW"``, ``"MEDIUM"``, ``"HIGH"``, ``"CRITICAL"``.
    score:
        The summed indicator weights (rounded to 2 decimals).
    reasons:
        Human-readable reasons, one per contributing indicator.
    indicators:
        The list of contributing :class:`Indicator` objects.
    """

    level: str = "LOW"
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)
    indicators: List[Indicator] = field(default_factory=list)

    def to_dict(self) -> Dict:
        """Return a JSON-serializable dict of this result."""
        return {
            "level": self.level,
            "score": self.score,
            "reasons": list(self.reasons),
            "indicators": [ind.to_dict() for ind in self.indicators],
        }


def detect_anomalies(message: EmailMessage, from_domain: str) -> Anomalies:
    """Detect header-level anomalies in a parsed message.

    Parameters
    ----------
    message:
        The parsed email message.
    from_domain:
        The domain of the From address, used for Message-ID alignment.

    Returns
    -------
    Anomalies
        The collected anomaly flags and notes.
    """
    anomalies = Anomalies()

    message_id = get_header(message, "Message-ID")
    if not message_id:
        anomalies.missing_message_id = True
        anomalies.notes.append("Message-ID header is missing.")
    else:
        mid_domain = domain_of(message_id.strip("<>"))
        anomalies.message_id_domain = mid_domain
        if from_domain and mid_domain and not domains_aligned(mid_domain, from_domain):
            anomalies.message_id_domain_mismatch = True
            anomalies.notes.append(
                f"Message-ID domain '{mid_domain}' does not align with From "
                f"domain '{from_domain}'."
            )

    date_header = get_header(message, "Date")
    if not date_header:
        anomalies.missing_date = True
        anomalies.notes.append("Date header is missing.")
    else:
        from email.utils import parsedate_to_datetime

        try:
            parsedate_to_datetime(date_header)
        except (TypeError, ValueError, IndexError):
            anomalies.suspicious_date = True
            anomalies.notes.append(f"Date header is unparsable: {date_header!r}.")

    mailer = get_header(message, "X-Mailer")
    if mailer:
        anomalies.mailer = mailer
        lowered = mailer.lower()
        if any(sig in lowered for sig in SUSPICIOUS_MAILERS):
            anomalies.suspicious_mailer = True
            anomalies.notes.append(f"Suspicious X-Mailer value: {mailer!r}.")

    return anomalies


def build_indicators(
    message: EmailMessage,
    auth: AuthResult,
    addresses: AddressResult,
    received: ReceivedResult,
) -> Tuple[List[Indicator], Anomalies]:
    """Assemble the weighted indicator list and anomaly findings.

    Parameters
    ----------
    message:
        The parsed email message (needed for anomaly detection).
    auth:
        The SPF/DKIM/DMARC result.
    addresses:
        The address-comparison / spoofing result.
    received:
        The received-chain result.

    Returns
    -------
    Tuple[List[Indicator], Anomalies]
        The list of contributing indicators and the anomaly findings.
    """
    indicators: List[Indicator] = []

    # --- Authentication indicators ---------------------------------------
    if auth.is_failing("spf"):
        indicators.append(Indicator("spf_fail", 3.0, "SPF authentication failed."))
    elif auth.is_suspicious("spf"):
        indicators.append(
            Indicator("spf_soft", 1.5, f"SPF result is weak ({auth.spf}).")
        )

    if auth.is_failing("dkim"):
        indicators.append(Indicator("dkim_fail", 3.0, "DKIM signature failed."))
    elif auth.is_suspicious("dkim"):
        indicators.append(
            Indicator("dkim_soft", 1.0, f"DKIM result is weak ({auth.dkim}).")
        )

    if auth.is_failing("dmarc"):
        indicators.append(Indicator("dmarc_fail", 3.5, "DMARC alignment failed."))
    elif auth.is_suspicious("dmarc"):
        indicators.append(
            Indicator("dmarc_soft", 1.5, f"DMARC result is weak ({auth.dmarc}).")
        )

    # --- Address / spoofing indicators -----------------------------------
    if addresses.from_returnpath_mismatch:
        indicators.append(
            Indicator(
                "from_returnpath_mismatch",
                2.5,
                f"From domain '{addresses.from_domain}' differs from Return-Path "
                f"domain '{addresses.return_path_domain}'.",
            )
        )
    if addresses.reply_to_divergence:
        indicators.append(
            Indicator(
                "reply_to_divergence",
                2.0,
                f"Reply-To domain '{addresses.reply_to_domain}' diverges from "
                f"From domain '{addresses.from_domain}'.",
            )
        )
    for issue in addresses.display_name_issues:
        # A clear display-name brand impersonation is a strong standalone tell,
        # so weight it high enough (>= the MEDIUM threshold) that a single such
        # finding on its own escalates the message out of LOW.
        indicators.append(Indicator("display_name_spoof", 3.0, issue))

    # --- Received-chain indicators ---------------------------------------
    if received.abnormal_hop_count:
        indicators.append(
            Indicator(
                "abnormal_hop_count",
                1.5,
                f"Abnormally long relay chain ({received.hop_count} hops).",
            )
        )
    if received.has_bad_delay:
        indicators.append(
            Indicator(
                "bad_transit_delay",
                1.5,
                "Negative or implausibly large transit delay between relays.",
            )
        )

    # --- Header anomaly indicators ---------------------------------------
    anomalies = detect_anomalies(message, addresses.from_domain)
    if anomalies.missing_message_id:
        indicators.append(
            Indicator("missing_message_id", 1.0, "Message-ID header is missing.")
        )
    if anomalies.message_id_domain_mismatch:
        indicators.append(
            Indicator(
                "message_id_mismatch",
                1.5,
                f"Message-ID domain '{anomalies.message_id_domain}' does not "
                f"align with the From domain.",
            )
        )
    if anomalies.missing_date:
        indicators.append(Indicator("missing_date", 0.5, "Date header is missing."))
    if anomalies.suspicious_date:
        indicators.append(
            Indicator("suspicious_date", 0.5, "Date header is present but unparsable.")
        )
    if anomalies.suspicious_mailer:
        indicators.append(
            Indicator(
                "suspicious_mailer",
                1.0,
                f"Suspicious/bulk X-Mailer: {anomalies.mailer!r}.",
            )
        )

    return indicators, anomalies


def level_for_score(score: float) -> str:
    """Map a numeric score onto a risk level string.

    Parameters
    ----------
    score:
        The aggregate indicator score.

    Returns
    -------
    str
        The highest level whose threshold is met.
    """
    level = "LOW"
    for threshold, name in LEVEL_THRESHOLDS:
        if score >= threshold:
            level = name
    return level


def aggregate(indicators: List[Indicator]) -> RiskResult:
    """Aggregate weighted indicators into a :class:`RiskResult`.

    Parameters
    ----------
    indicators:
        The list of contributing indicators (may be empty).

    Returns
    -------
    RiskResult
        The overall level, score and reasons.
    """
    score = round(sum(ind.weight for ind in indicators), 2)
    level = level_for_score(score)
    reasons = [ind.description for ind in indicators]
    if not reasons:
        reasons = ["No phishing indicators detected from headers."]
    return RiskResult(
        level=level,
        score=score,
        reasons=reasons,
        indicators=list(indicators),
    )


def score(indicators: List[Indicator]) -> RiskResult:
    """Alias for :func:`aggregate` (stable name for unit tests)."""
    return aggregate(indicators)
