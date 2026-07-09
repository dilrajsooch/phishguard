# Pushing PhishGuard to GitHub

This repository has an initial commit ready. No remote is configured and no credentials are stored — push manually with either option below.

**Suggested repo name:** `phishguard`
**Suggested description:** Offline, stdlib-only Python CLI that detects phishing and sender spoofing from raw email headers (SPF/DKIM/DMARC, address mismatches, brand spoofing, relay-chain analysis) with a weighted LOW–CRITICAL risk score and text/JSON output.

## Option A — GitHub CLI (`gh`)

From inside this project folder:

```bash
gh repo create phishguard --public --source=. --remote=origin --push
```

This creates the repo, adds it as `origin`, and pushes `main` in one step.

## Option B — Plain git

1. Create a new **empty** public repo named `phishguard` on GitHub (no README/license/.gitignore).
2. From inside this project folder:

```bash
git remote add origin https://github.com/<your-username>/phishguard.git
git push -u origin main
```

Replace `<your-username>` with your GitHub username.
