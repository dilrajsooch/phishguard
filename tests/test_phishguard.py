"""PhishGuard regression and unit test-suite.

Covers the reviewer-named pure functions plus end-to-end sanity on the bundled
sample messages. Tests assert *intended* behavior; they must not be weakened to
paper over real bugs.
"""

from __future__ import annotations

import json

import pytest

from conftest import read_sample

from phishguard import analyze_email
from phishguard.parser import (
    PhishGuardError,
    domains_aligned,
    parse_address,
    parse_addresses,
)
from phishguard.auth import (
    analyze_auth,
    parse_authentication_results,
    parse_received_spf,
)
from phishguard.spoofing import detect_display_name_spoof
from phishguard.received import analyze_received
from phishguard.scoring import level_for_score
from phishguard.report import render_json, render_text
from phishguard import cli

from email import message_from_bytes
from email.policy import default as default_policy


def _msg(raw: bytes):
    """Parse raw bytes into an EmailMessage the way the package does."""
    return message_from_bytes(raw, policy=default_policy)


# ---------------------------------------------------------------------------
# 1. Regression for P0-1: mixed naive (-0000) and aware (-0400) timestamps.
# ---------------------------------------------------------------------------
def test_mixed_timezone_received_does_not_raise():
    raw = (
        b"From: sender@example.com\n"
        b"Received: from a.example.com by mx.example.com;"
        b" Wed, 08 Jul 2026 09:15:07 -0400\n"
        b"Received: from origin.example.com by a.example.com;"
        b" Wed, 08 Jul 2026 13:15:00 -0000\n"
        b"Subject: hi\n\nbody\n"
    )
    # Must not raise despite naive/aware mix.
    result = analyze_email(raw)
    delays = [h["delay_seconds"] for h in result["received"]["hops"]]
    # A delay is either a float or None; never a crash.
    for d in delays:
        assert d is None or isinstance(d, float)
    # At least one hop delay was computed across the tz boundary.
    assert any(isinstance(d, float) for d in delays)


# ---------------------------------------------------------------------------
# 2. detect_display_name_spoof false-positive guard (P1-1).
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "display, domain",
    [
        ("Your Purchase Receipt", "shop.example.com"),
        ("First National Bank", "fnb-example.com"),
    ],
)
def test_display_name_spoof_no_false_positive(display, domain):
    assert detect_display_name_spoof(display, domain) == []


def test_display_name_spoof_true_positive():
    issues = detect_display_name_spoof("PayPal Support", "evil.ru")
    assert issues  # non-empty
    assert "paypal" in issues[0].lower()


# ---------------------------------------------------------------------------
# 3. Brand-impersonation-only message → risk >= MEDIUM (P1-2 calibration).
# ---------------------------------------------------------------------------
def test_brand_impersonation_only_reaches_medium():
    raw = (
        b"From: \"PayPal Support\" <security@evil-example.com>\n"
        b"To: victim@recipient.net\n"
        b"Subject: verify your account\n"
        b"Date: Wed, 08 Jul 2026 09:15:02 -0400\n"
        b"Message-ID: <abc123@evil-example.com>\n"
        b"\nbody\n"
    )
    result = analyze_email(raw)
    assert result["risk"]["level"] in {"MEDIUM", "HIGH", "CRITICAL"}
    assert result["risk"]["level"] != "LOW"
    assert result["risk"]["score"] >= 3.0


# ---------------------------------------------------------------------------
# 4. empty / None / whitespace input → PhishGuardError.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [None, b"", "", "   \n\t  ", b"   \n"])
def test_bad_input_raises(bad):
    with pytest.raises(PhishGuardError):
        analyze_email(bad)


# ---------------------------------------------------------------------------
# 5. Zero Received headers → hop_count == 0, no crash.
# ---------------------------------------------------------------------------
def test_zero_received_headers():
    raw = b"From: a@b.com\nSubject: hi\n\nbody\n"
    result = analyze_email(raw)
    assert result["received"]["hop_count"] == 0
    assert result["received"]["hops"] == []


# ---------------------------------------------------------------------------
# 6. parse_authentication_results: case / whitespace / topmost / sp=reject.
# ---------------------------------------------------------------------------
def test_parse_authentication_results_mixed_case_and_whitespace():
    value = "mx.example.com;  SPF = Pass  smtp.mailfrom=a.com; DKIM=Fail; DmArC=fail"
    out = parse_authentication_results(value)
    assert out["spf"] == "pass"
    assert out["dkim"] == "fail"
    assert out["dmarc"] == "fail"


def test_parse_authentication_results_sp_reject_not_spf():
    # 'sp=reject' is a DMARC subdomain policy, not an SPF verdict.
    value = "mx.example.com; dmarc=pass (p=none sp=reject) header.from=a.com"
    out = parse_authentication_results(value)
    assert out.get("dmarc") == "pass"
    assert "spf" not in out


def test_analyze_auth_multiple_headers_topmost_wins():
    raw = (
        b"From: a@b.com\n"
        b"Authentication-Results: mx1; spf=pass; dkim=pass; dmarc=pass\n"
        b"Authentication-Results: mx2; spf=fail; dkim=fail; dmarc=fail\n"
        b"Subject: hi\n\nbody\n"
    )
    result = analyze_auth(_msg(raw))
    assert result.spf == "pass"
    assert result.dkim == "pass"
    assert result.dmarc == "pass"


# ---------------------------------------------------------------------------
# 7. parse_received_spf variants.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value, expected",
    [
        ("Pass (mx: designates ... as permitted sender)", "pass"),
        ("Fail (does not designate)", "fail"),
        ("SoftFail (transitioning)", "softfail"),
        ("", None),
        ("   ", None),
        (None, None),
    ],
)
def test_parse_received_spf(value, expected):
    assert parse_received_spf(value) == expected


# ---------------------------------------------------------------------------
# 8. Address parsing variants.
# ---------------------------------------------------------------------------
def test_parse_address_angle_addr():
    assert parse_address("<bob@example.com>") == ("", "bob@example.com")


def test_parse_address_display_and_addr():
    assert parse_address('"Acme" <billing@acme.com>') == ("Acme", "billing@acme.com")


def test_parse_address_bare():
    assert parse_address("bob@example.com") == ("", "bob@example.com")


def test_parse_address_rfc2047_encoded_display():
    # "=?utf-8?b?w4ljbWU=?=" decodes to "Écme"
    display, addr = parse_address("=?utf-8?b?w4ljbWU=?= <billing@acme.com>")
    assert addr == "billing@acme.com"
    assert display  # non-empty decoded display name


def test_parse_address_null_return_path():
    assert parse_address("<>") == ("", "")


def test_parse_address_malformed():
    # A malformed value must be handled gracefully (no crash) and yield a
    # 2-tuple of strings; stdlib parseaddr places a bare token in the addr slot.
    display, addr = parse_address("not-an-address")
    assert display == ""
    assert isinstance(addr, str)


def test_parse_address_missing():
    assert parse_address(None) == ("", "")
    assert parse_address("") == ("", "")


def test_parse_addresses_multiple():
    out = parse_addresses("a@x.com, \"B\" <b@y.com>")
    addrs = [a for _, a in out]
    assert "a@x.com" in addrs
    assert "b@y.com" in addrs


# ---------------------------------------------------------------------------
# 9. domains_aligned.
# ---------------------------------------------------------------------------
def test_domains_aligned_subdomain_true():
    assert domains_aligned("mail.corp.example.com", "example.com") is True


def test_domains_aligned_empty_false():
    assert domains_aligned("", "example.com") is False
    assert domains_aligned("example.com", "") is False
    assert domains_aligned("", "") is False


def test_domains_aligned_unrelated_false():
    assert domains_aligned("evil.ru", "paypal.com") is False


# ---------------------------------------------------------------------------
# 10. Received delays / hop-count anomalies.
# ---------------------------------------------------------------------------
def _received_block(times):
    lines = [b"From: a@b.com"]
    # Build header order recipient->sender (topmost = latest). Provide in that
    # order so the module reverses correctly; times given sender->recipient.
    for i, t in enumerate(reversed(times)):
        lines.append(
            b"Received: from h%d.example.com by n%d.example.com; %s"
            % (i, i, t.encode())
        )
    lines.append(b"Subject: t")
    lines.append(b"")
    lines.append(b"body")
    return b"\n".join(lines)


def test_received_ascending_positive_delay():
    raw = _received_block(
        [
            "Wed, 08 Jul 2026 09:15:00 -0400",
            "Wed, 08 Jul 2026 09:15:05 -0400",
        ]
    )
    res = analyze_received(_msg(raw))
    delays = [h.delay_seconds for h in res.hops if h.delay_seconds is not None]
    assert delays and all(d > 0 for d in delays)
    assert res.has_bad_delay is False


def test_received_backwards_delay_flagged():
    # A backwards jump beyond the allowed clock-skew window (-60s) is flagged.
    raw = _received_block(
        [
            "Wed, 08 Jul 2026 09:20:00 -0400",
            "Wed, 08 Jul 2026 09:15:00 -0400",  # 5 min earlier than previous
        ]
    )
    res = analyze_received(_msg(raw))
    assert res.has_bad_delay is True


def test_received_huge_gap_flagged():
    raw = _received_block(
        [
            "Wed, 08 Jul 2026 09:15:00 -0400",
            "Fri, 10 Jul 2026 09:15:00 -0400",  # ~2 days later
        ]
    )
    res = analyze_received(_msg(raw))
    assert res.has_bad_delay is True


def test_received_unparseable_timestamp_no_crash():
    raw = (
        b"From: a@b.com\n"
        b"Received: from h by n; not-a-real-date\n"
        b"Subject: t\n\nbody\n"
    )
    res = analyze_received(_msg(raw))
    assert res.hop_count == 1
    assert res.hops[0].timestamp is None
    assert res.hops[0].delay_seconds is None


def test_received_abnormal_hop_count():
    times = [
        "Wed, 08 Jul 2026 09:%02d:00 -0400" % (m) for m in range(9)
    ]  # 9 hops > 8
    raw = _received_block(times)
    res = analyze_received(_msg(raw))
    assert res.hop_count == 9
    assert res.abnormal_hop_count is True


# ---------------------------------------------------------------------------
# 11. level_for_score boundaries (thresholds 0 / 3 / 6 / 9 after calibration).
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "score, level",
    [
        (0.0, "LOW"),
        (2.9, "LOW"),
        (3.0, "MEDIUM"),
        (5.9, "MEDIUM"),
        (6.0, "HIGH"),
        (8.9, "HIGH"),
        (9.0, "CRITICAL"),
        (100.0, "CRITICAL"),
    ],
)
def test_level_for_score_boundaries(score, level):
    assert level_for_score(score) == level


# ---------------------------------------------------------------------------
# 12. Message-ID anomalies.
# ---------------------------------------------------------------------------
def test_message_id_missing_flagged():
    raw = b"From: a@example.com\nSubject: t\n\nbody\n"
    result = analyze_email(raw)
    assert result["anomalies"]["missing_message_id"] is True


def test_message_id_domain_mismatch_flagged():
    raw = (
        b"From: a@example.com\n"
        b"Message-ID: <xyz@evil.ru>\n"
        b"Subject: t\n\nbody\n"
    )
    result = analyze_email(raw)
    assert result["anomalies"]["message_id_domain_mismatch"] is True


def test_message_id_aligned_not_flagged():
    raw = (
        b"From: a@example.com\n"
        b"Message-ID: <xyz@mail.example.com>\n"
        b"Subject: t\n\nbody\n"
    )
    result = analyze_email(raw)
    assert result["anomalies"]["missing_message_id"] is False
    assert result["anomalies"]["message_id_domain_mismatch"] is False


# ---------------------------------------------------------------------------
# 13. CLI behavior.
# ---------------------------------------------------------------------------
def test_cli_analyze_ok():
    assert cli.main(["analyze", "samples/phishing.eml"]) == 0


def test_cli_json_valid(capsys):
    rc = cli.main(["analyze", "samples/phishing.eml", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)  # round-trip
    assert "risk" in parsed
    assert parsed["risk"]["level"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_cli_nonexistent_file_exit_2():
    assert cli.main(["analyze", "no/such/file.eml"]) == 2


def test_cli_no_subcommand_exit_2():
    assert cli.main([]) == 2


# ---------------------------------------------------------------------------
# 14. Renderers on a minimal (From-only) message → no KeyError.
# ---------------------------------------------------------------------------
def test_renderers_minimal_message():
    raw = b"From: a@b.com\n\nbody\n"
    result = analyze_email(raw)
    text = render_text(result)
    assert "PhishGuard" in text
    js = render_json(result)
    assert json.loads(js)["risk"]["level"]


# ---------------------------------------------------------------------------
# 15. End-to-end sanity on bundled samples.
# ---------------------------------------------------------------------------
def test_sample_benign_low():
    result = analyze_email(read_sample("benign.eml"))
    assert result["risk"]["level"] == "LOW"


@pytest.mark.parametrize("name", ["spoofed.eml", "phishing.eml"])
def test_sample_malicious_high_or_critical(name):
    result = analyze_email(read_sample(name))
    assert result["risk"]["level"] in {"HIGH", "CRITICAL"}
