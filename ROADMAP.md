# PhishGuard Roadmap

PhishGuard today is a fully offline, headers-only analyzer. The roadmap below extends its coverage while keeping the "safe to run on hostile mail" default intact — anything that touches the network is opt-in.

## Near-term

- **DMARC alignment policy evaluation** — parse the sender's published DMARC record semantics (`p=`, `sp=`, `adkim`/`aspf` alignment mode) from the `Authentication-Results` header and reason about relaxed vs strict alignment, rather than treating DMARC as a single pass/fail token.
- **Homoglyph / IDN display-name detection** — flag Unicode look-alike characters and punycode (`xn--`) domains used to imitate trusted brands (e.g. `pаypal.com` with a Cyrillic "а").
- **Curated, extensible brand list** — move the impersonation keyword set into a data file users can extend, with per-brand legitimate domains to cut false positives.
- **Batch / mbox mode** — analyze a directory of `.eml` files or an `mbox` archive and emit a CSV/JSON summary sorted by risk.

## Mid-term

- **Opt-in online enrichment** — a clearly-flagged `--online` mode for live SPF-record lookups, DNSBL/RBL checks on relay IPs, and MX validation, kept strictly separate from the default offline path.
- **`.msg` (Outlook) support** — parse Microsoft `.msg` containers in addition to RFC 822 `.eml`.
- **MIME body & URL extraction** — optionally surface embedded URLs, attachment types, and mismatched anchor text (still local, still no fetching) to complement header analysis.
- **Received-IP geolocation/ASN hints** — offline IP-to-ASN mapping to flag relays inconsistent with the claimed sender org.

## Long-term

- **Rule engine** — a YARA-style, user-authored rule format for custom header/indicator matching, so teams can encode org-specific detections.
- **SOAR / ticketing integration** — emit findings in a format consumable by TheHive, Cortex, or a generic webhook, and accept messages forwarded from an abuse mailbox.
- **Confidence calibration** — replace static indicator weights with a tunable/learned scoring model validated against labeled phishing corpora, with precision/recall reporting.
- **Library-mode stability guarantees** — freeze and version the `analyze_email` result schema so downstream automation can depend on it.
