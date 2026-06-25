<h1 align="center">clonehunter</h1>
<p align="center"><b>Hunt phishing clones of any brand.</b> Find the lookalike domain before your users get phished by it.</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-blue?logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/deps-stdlib%20(+rich)-success">
  <img src="https://img.shields.io/badge/use-brand%20protection%20%C2%B7%20threat%20intel-7c4dff">
  <img src="https://img.shields.io/badge/license-MIT-green">
</p>

---

Phishing starts with a lookalike domain. `clonehunter` generates the variations an attacker would register, finds the ones that are **actually live**, optionally enriches each with HTTP/TLS/MX data, scores them 0-100 with per-signal explanations, and builds a visual **rogues' gallery** you can hand to a SOC or brand-protection team.

## Demo

```text
$ clonehunter scan github.com --http --max 60

[info] 1847 candidates generated, checking 60 (--max 60)
clonehunter - github.com - 14 live lookalikes (3 critical, 4 high)

 Risk  Domain                    IP              Flags     Top signals
 85    github-login.com          212.104.128.3   PW MX TLS  login form, MX present, young cert
 80    github-secure.com         140.113.209.22  MX TLS    MX, young cert, phishing keyword
 75    g1thub.com                1.2.3.4         TLS       IDN/homoglyph, resolving, young TLS
 40    account-github.com        172.238.172.1             phishing keyword, resolving
 ...
```

Those `github-login.com` / `github-secure.com` hits are **really registered** - exactly the combosquats used in credential-harvesting campaigns.

## What it generates (1,800+ candidates per domain)

Every squatting family, deduplicated:

| Engine | Example (github.com) |
|---|---|
| Omission | gthub.com, gihub.com |
| Repetition | giithub.com, githhuub.com |
| Transposition | igthub.com, gtiHub.com |
| Adjacent-key substitution | fithub.com, githun.com |
| Insertion | agithub.com, grithub.com |
| Replacement | g1thub.com, g1thu8.com |
| Homoglyph/IDN | giThub.com (Cyrillic a), g-i-t-h-u-b.com |
| Vowel swap | guthub.com, github.com with all vowel permutations |
| Bitsquatting | githuc.com (single bit flip) |
| TLD swap | github.net, github.io, github.xyz (34 TLDs) |
| Combosquat | github-login.com, secure-github.com, githubpay.com (30 keywords x 4 forms) |
| Hyphenation | git-hub.com, g-ithub.com |
| Missing dot | wwwgithub.com, githubwww.com |

## Scoring - 0 to 100 with per-signal breakdown

Each live domain gets a risk score from explainable signals:

| Signal | Points |
|---|---|
| Registered / resolves | +20 |
| IDN/homoglyph spoof (Punycode) | +25 |
| Phishing keyword in name | +10 |
| Login / password form detected | +20 |
| Brand name appears in page body | +10 |
| MX record present (can receive mail) | +15 |
| Very young TLS cert (under 30 days old) | +20 |
| Young TLS cert (under 90 days old) | +10 |
| Let's Encrypt cert | +5 |
| HTTP 200/301/302 live response | +5 |
| Parked / for-sale page | -10 |

## Install and run

```bash
git clone https://github.com/Halting24/clonehunter && cd clonehunter
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt      # just 'rich' for pretty output

# List all candidate lookalikes
clonehunter permute paypal.com

# Fast DNS-only scan (no HTTP)
clonehunter scan github.com

# Deep scan with HTTP/TLS/MX enrichment
clonehunter scan github.com --http

# Cap candidates, tune concurrency, save all output formats
clonehunter scan github.com --http --max 200 --concurrency 30 \
  --out report.html --json results.json --csv results.csv

# Exclude the brand's own legitimate domains
echo "github.com\ngithubstatus.com\ngithubenterprise.com" > safe.txt
clonehunter scan github.com --http --allowlist safe.txt

# Show a takedown-formatted summary of highest-risk domains
clonehunter scan github.com --http --takedown

# Use a custom TLD list
clonehunter scan github.com --tlds com,net,org,io,app,xyz --max 100
```

## Flags reference

### `permute <domain>`

Generate and print all candidate lookalike domains.

| Flag | Default | Description |
|---|---|---|
| `--tlds <list>` | 34 built-in | Comma-separated TLD list to use for TLD-swap engine |

### `scan <domain>`

Resolve candidates and optionally enrich them.

| Flag | Default | Description |
|---|---|---|
| `--http` | off | Enable deep HTTP/TLS/MX enrichment for each live domain |
| `--max <n>` | 300 | Cap the number of candidates checked |
| `--concurrency <n>` | 20 | Max parallel worker threads |
| `--tlds <list>` | 34 built-in | Comma-separated TLD list for TLD-swap engine |
| `--out <file>` | none | Write self-contained HTML rogues' gallery |
| `--json <file>` | none | Write full JSON results (all fields) |
| `--csv <file>` | none | Write CSV results (one row per domain) |
| `--allowlist <file>` | none | Path to file of legitimate domains to exclude (one per line) |
| `--takedown` | off | Print takedown-formatted view of highest-risk domains |

## Output formats

**HTML** (`--out report.html`) - self-contained dark-themed rogues' gallery with color-coded risk rows, signal lists, TLS details, and a summary dashboard. No external CDN dependencies.

**JSON** (`--json results.json`) - machine-readable full dump including all HTTP, TLS, and MX fields.

**CSV** (`--csv results.csv`) - spreadsheet-ready with all enrichment columns.

**Takedown view** (`--takedown`) - formatted panels listing each high-risk domain with its IP, rDNS, MX status, TLS issuer, and all risk signals. Useful for paste-and-send abuse reports.

## Allowlist

Create a plain-text file with one domain per line (the brand's own legitimate properties):

```text
# safe.txt
github.com
githubenterprise.com
githubstatus.com
github.io
```

Pass it with `--allowlist safe.txt` and those domains will never appear in results.

## Architecture

Single file (`clonehunter.py`), Python 3.9+, stdlib only plus optional `rich`. No third-party DNS libraries - MX lookups are implemented via a raw UDP DNS query using `socket` and `struct`. TLS certificate details (issuer, SANs, age) use the stdlib `ssl` module. HTTP fetches use `urllib.request` with manual redirect chain tracking.

- Concurrency via `concurrent.futures.ThreadPoolExecutor`
- Per-request timeouts (DNS 3s, HTTP 6s, TLS 5s, MX 3s)
- Handles IDNA / Punycode encoding automatically
- Degrades gracefully if `rich` is not installed

## Why it stands out

This is genuine **threat-intel tradecraft** (the engine behind dnstwist / URLCrazy), rebuilt from scratch in a single clean file - and it surfaces *real* malicious infrastructure on the first run, not toy data. TLS certificate age is a particularly strong phishing signal: attackers spin up fresh certs hours before a campaign goes live.

## Use responsibly

For defending brands you own or are authorized to protect. Do not interact with malicious sites beyond what your authorization allows.

---
<p align="center"><i>Part of a cybersecurity project series - <a href="https://github.com/Halting24">@Halting24</a></i></p>
