<h1 align="center">🎣 clonehunter</h1>
<p align="center"><b>Hunt phishing clones of any brand.</b> Find the lookalike domain before your users get phished by it.</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-blue?logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/deps-stdlib%20(+rich)-success">
  <img src="https://img.shields.io/badge/use-brand%20protection%20%C2%B7%20threat%20intel-7c4dff">
  <img src="https://img.shields.io/badge/license-MIT-green">
</p>

---

Phishing starts with a lookalike domain. `clonehunter` generates the variations an attacker would register, finds the ones that are **actually live**, fetches them to spot fake login pages, and builds a visual **rogues' gallery** so you can act.

## Demo — real results

```text
$ clonehunter scan github.com
clonehunter · github.com · 48 live lookalikes
 risk  domain                IP                flags  why
 65    g1thub.com            …                 🔑     resolves, IDN/homoglyph spoof, login form
 40    account-github.com    172.238.172.122          resolves, phishing keyword in name
 40    github-login.com      212.104.128.3            resolves, phishing keyword in name
 40    github-verify.com     140.113.209.22           resolves, phishing keyword in name
 ...
```

Those `github-login.com` / `github-verify.com` hits are **really registered** — exactly the combosquats used in credential-harvesting campaigns.

## What it generates

For one brand it expands to ~80–300 candidates across every squatting family:

`typos` (omission · repetition · transposition · adjacent-key) · `homoglyph/IDN` (`а`→a Cyrillic, `0`→o, `rn`→m) · `TLD swaps` (.com→.net/.io/.app/.xyz…) · `combosquats` (`secure-brand`, `brand-login`, `brand-verify`)

## Scoring

Each live domain gets a 0–100 risk from explainable signals: **registered** (resolves), **IDN/homoglyph** spoof, **has a login form**, **mentions the brand**, **phishing keyword** in the name.

## Install & run

```bash
git clone https://github.com/Halting24/clonehunter && cd clonehunter
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # just 'rich'

clonehunter permute paypal.com                          # list the candidates
clonehunter scan github.com                             # DNS-only (fast)
clonehunter scan github.com --http --out report.html    # + login-form checks + gallery
```

`--http` fetches each live site to detect fake login forms and brand mentions; `--out` writes a styled HTML rogues' gallery you can hand to a SOC or brand-protection team.

## Why it stands out

This is genuine **threat-intel tradecraft** (the engine behind dnstwist / URLCrazy), rebuilt from scratch — and it surfaces *real* malicious infrastructure on the first run, not toy data.

## ⚠️ Use responsibly

For defending brands you own / are authorized to protect. Don't interact with malicious sites beyond what your authorization allows.

---
<p align="center"><i>Part of a cybersecurity project series · <a href="https://github.com/Halting24">@Halting24</a></i></p>
