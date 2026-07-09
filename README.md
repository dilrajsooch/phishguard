# PhishGuard

**Offline phishing email header analyzer — flag sender spoofing and malicious relays from a raw `.eml`, with zero network calls.**

`Python 3.9+` | `stdlib-only runtime` | `pytest (55 tests)` | `100% offline`

## The problem it solves

Phishing email overwhelmingly relies on two tricks that live in the headers: **impersonating a trusted sender** (spoofed `From`, brand-lookalike display names, mismatched `Return-Path`/`Reply-To`) and **routing through suspicious infrastructure** (odd relay chains, failed SPF/DKIM/DMARC). Analysts triaging a suspicious message need to answer "is this spoofed?" quickly and *safely* — without clicking links, rendering HTML, or leaking the fact that the mailbox is under investigation.

PhishGuard reads a raw email and reports spoofing and phishing indicators **from the headers alone**. It makes **no network requests** and never touches the message body, so it is safe to run directly on hostile mail. Every signal is aggregated into a weighted `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` risk score with plain-English reasons, in either a human-readable report or machine-readable JSON for pipelines.

## Features

- **Authentication verdicts** — parses `Authentication-Results` and `Received-SPF` into SPF, DKIM, and DMARC results (`pass`/`fail`/`softfail`/`none`/`neutral`/`temperror`/`permperror`), tolerant of casing, spacing, and missing headers.
- **Address mismatch detection** — flags `From` vs `Return-Path` (envelope) domain mismatch and `Reply-To` divergence from `From`, with subdomain-aware alignment.
- **Display-name / brand spoofing** — catches display names that embed a different email address, or reference a known brand (e.g. "PayPal") from an unrelated sending domain, using word-boundary matching to avoid false hits like *"pur**chase**"*.
- **Received hop analysis** — reconstructs the relay chain, counts hops, computes per-hop transit delays, and flags abnormal hop counts and impossible/negative delays. Handles mixed naive/timezone-aware timestamps without crashing.
- **Header anomalies** — missing/mismatched `Message-ID` domain, missing or implausible `Date`, and suspicious/bulk `X-Mailer` values.
- **Weighted risk scoring** — indicators are weighted and aggregated into a numeric score mapped to `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`, each with human-readable reasons.
- **Text + JSON output**, plus **stdin** support for piping.

## Architecture

PhishGuard is a small, modular package. Data flows one direction: raw bytes → parsed message → independent analyzers → scorer → renderer.

- `parser.py` — loads raw bytes/str into a parsed `EmailMessage` (with an input-size cap) and provides address/domain helpers (`parse_address`, `domain_of`, `registered_domain`, `domains_aligned`).
- `auth.py` — parses `Authentication-Results` / `Received-SPF` into an `AuthResult` of SPF/DKIM/DMARC verdicts.
- `spoofing.py` — `From`/`Return-Path`/`Reply-To` mismatch and display-name/brand spoof detection → `AddressResult`.
- `received.py` — parses the `Received:` chain into `Hop` records with delays → `ReceivedResult`.
- `scoring.py` — `detect_anomalies`, builds weighted `Indicator`s, and aggregates them into a `RiskResult` (level + score + reasons).
- `report.py` — renders the result dict as text (`render_text`) or JSON (`render_json`).
- `cli.py` — the `analyze` subcommand: argument parsing, stdin, flags, and exit codes.

The public API is a single function:

```python
from phishguard import analyze_email

result = analyze_email(raw_bytes_or_str)   # -> dict
# result keys: "auth", "addresses", "received", "anomalies", "risk"
# result["risk"] -> {"level", "score", "reasons", "indicators"}
```

## Setup & usage

No dependencies to install for the runtime — it is standard library only.

```bash
git clone https://github.com/dilrajsooch/phishguard.git
cd phishguard

# Analyze a file
python -m phishguard analyze samples/spoofed.eml

# Machine-readable output
python -m phishguard analyze samples/phishing.eml --json

# Full hop table and raw auth headers
python -m phishguard analyze samples/phishing.eml --verbose

# Read from stdin
cat suspicious.eml | python -m phishguard analyze -
```

Installing the package (`pip install -e .`) also exposes a `phishguard` console command, so `phishguard analyze <file>` works directly.

### Example text output (trimmed)

```
============================================================
PhishGuard — Email Header Analysis Report
============================================================
RISK LEVEL : CRITICAL
RISK SCORE : 18.0

Reasons
-------
  * SPF authentication failed.
  * DMARC alignment failed.
  * From domain 'paypa1-secure.com' differs from Return-Path domain 'mailer-blast.ru'.
  * Reply-To domain 'mailer-blast.ru' diverges from From domain 'paypa1-secure.com'.
  * Display name references brand 'paypal' but sending domain is 'paypa1-secure.com', not 'paypal.com'.
  * Suspicious/bulk X-Mailer: 'PHPMailer 6.1 (mass mailer)'.

Authentication
--------------
  SPF   : fail
  DKIM  : none
  DMARC : fail
```

### Example JSON output (snippet)

```json
{
  "risk": { "level": "CRITICAL", "score": 18.0, "reasons": ["SPF authentication failed.", "..."] },
  "auth": { "spf": "fail", "dkim": "none", "dmarc": "fail" },
  "addresses": { "from_domain": "paypa1-secure.com", "from_returnpath_mismatch": true, "reply_to_divergence": true },
  "received": { "hop_count": 2, "host_chain": ["mx1.recipient.net", "mail.recipient.net"] },
  "anomalies": { "suspicious_mailer": true }
}
```

## Running the tests

```bash
pip install pytest
pytest -q
```

The suite has **55 tests** covering auth parsing, address/domain logic, display-name spoofing, received-chain delays (including the mixed-timezone regression), anomaly detection, score thresholds, the renderers, and the CLI. GitHub Actions CI (`.github/workflows/ci.yml`) runs the same suite across **Python 3.9, 3.11, and 3.12**.

## Ethical & legal note

PhishGuard is a **defensive analysis tool**. Run it only on mail you are authorized to inspect. Its output is a set of header-based **indicators, not proof** — SPF/DKIM/DMARC and relay heuristics can produce false positives (e.g. legitimate forwarders, mailing lists) and false negatives, and should support human judgement rather than replace it. The tool performs no network calls and does not exfiltrate, forward, or store analyzed mail; all processing is local and offline.

## Resume Bullet

> Built **PhishGuard**, an offline, standard-library-only Python CLI that detects phishing and sender spoofing from raw email headers — parsing SPF/DKIM/DMARC verdicts, `From`/`Return-Path`/`Reply-To` mismatches, display-name brand impersonation, and `Received` relay chains into a weighted `LOW`–`CRITICAL` risk score with text and JSON output; shipped as a modular 7-module package with a **55-test pytest suite** and GitHub Actions CI across **Python 3.9/3.11/3.12**, with zero network calls so it is safe to run on live malicious mail.
