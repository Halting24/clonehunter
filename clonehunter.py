#!/usr/bin/env python3
"""
clonehunter - hunt phishing clones of any brand domain.

Given a domain, it generates the lookalikes an attacker would register
(typosquats, homoglyph/IDN spoofs, bitsquats, TLD swaps, combosquats, and
more), checks which ones are actually live, optionally enriches each with
HTTP/TLS/MX data, scores them 0-100, and outputs an HTML rogues' gallery,
JSON, or CSV report.

Usage examples:
    clonehunter permute paypal.com
    clonehunter scan github.com
    clonehunter scan github.com --http --max 60 --out report.html
    clonehunter scan github.com --http --json results.json --csv results.csv
    clonehunter scan github.com --allowlist safe.txt
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import html
import io
import json
import socket
import ssl
import struct
import sys
import time
import urllib.request
import urllib.parse
import random
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Homoglyph / confusables map (expanded)
# ---------------------------------------------------------------------------
HOMOGLYPHS: dict[str, str] = {
    "a": "aаαàáâãäåæą",   # Latin-a, Cyrillic-a, Greek alpha, accents
    "b": "bЬвб6",
    "c": "cсç©",
    "d": "dԁ",
    "e": "eеéèêëęε3",
    "f": "f",
    "g": "g9ģĝğġ",
    "h": "hһн",
    "i": "iіïíìîį1l|",
    "j": "jј",
    "k": "kκķ",
    "l": "lіl1ľłļ|",
    "m": "mмrn",
    "n": "nոηñ",
    "o": "oоο0øõöôóòõœ",
    "p": "pр",
    "q": "qԛ",
    "r": "rгř",
    "s": "sѕ5ş$",
    "t": "tτţ+",
    "u": "uυūùúûüůų",
    "v": "vν",
    "w": "wωщ",
    "x": "xхχ",
    "y": "yуγý",
    "z": "zżźž2",
    "0": "0оοo",
    "1": "1lіi|",
    "2": "2ζz",
    "3": "3εe",
}

# Keyboard adjacency (QWERTY)
ADJ: dict[str, str] = {
    "q": "wa",    "w": "qeas",  "e": "wrds",  "r": "etdf",  "t": "rygf",
    "y": "tuhg",  "u": "yijh",  "i": "uokj",  "o": "iplk",  "p": "ol",
    "a": "qwsz",  "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop",
    "z": "asx",   "x": "zsdc",  "c": "xdfv",  "v": "cfgb",  "b": "vghn",
    "n": "bhjm",  "m": "njk",
}

# Large TLD set
DEFAULT_TLDS = [
    "com", "net", "org", "co", "io", "app", "xyz", "info", "online", "site",
    "live", "us", "uk", "ca", "de", "fr", "ru", "cn", "br", "in", "au",
    "pw", "to", "cc", "biz", "me", "tv", "click", "link", "tech", "top",
    "store", "shop", "web", "email", "digital", "global", "security", "secure",
]

# Phishing combosquat keywords
COMBO_KEYWORDS = [
    "secure", "login", "account", "verify", "support", "signin", "billing",
    "update", "auth", "portal", "help", "service", "services", "official",
    "bank", "pay", "wallet", "confirm", "validation", "access", "alerts",
    "myaccount", "recovery", "reset", "unlock", "member", "clients",
    "customer", "onlinebanking", "webmail", "mobile",
]

# Vowels for vowel-swap
VOWELS = set("aeiou")


# ---------------------------------------------------------------------------
# Domain splitting
# ---------------------------------------------------------------------------

def split_domain(domain: str) -> tuple[str, str]:
    """Return (name, tld) for a domain like 'github.com'."""
    name, _, tld = domain.strip().lower().partition(".")
    return name, tld or "com"


# ---------------------------------------------------------------------------
# Permutation engines
# ---------------------------------------------------------------------------

def _perm_omission(name: str, tld: str) -> set[str]:
    """Delete one character."""
    return {name[:i] + name[i + 1:] + "." + tld for i in range(len(name)) if len(name) > 1}


def _perm_repetition(name: str, tld: str) -> set[str]:
    """Double one character."""
    return {name[:i] + name[i] + name[i] + name[i + 1:] + "." + tld for i in range(len(name))}


def _perm_transposition(name: str, tld: str) -> set[str]:
    """Swap adjacent characters."""
    out: set[str] = set()
    for i in range(len(name) - 1):
        swapped = list(name)
        swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
        out.add("".join(swapped) + "." + tld)
    return out


def _perm_adjacent_key(name: str, tld: str) -> set[str]:
    """Replace each char with adjacent keyboard key."""
    out: set[str] = set()
    for i, ch in enumerate(name):
        for r in ADJ.get(ch, ""):
            out.add(name[:i] + r + name[i + 1:] + "." + tld)
    return out


def _perm_insertion(name: str, tld: str) -> set[str]:
    """Insert an adjacent key next to each char."""
    out: set[str] = set()
    for i, ch in enumerate(name):
        for r in ADJ.get(ch, ""):
            out.add(name[:i] + r + name[i:] + "." + tld)
            out.add(name[:i + 1] + r + name[i + 1:] + "." + tld)
    return out


def _perm_replacement(name: str, tld: str) -> set[str]:
    """Replace each char with a common look-alike letter."""
    replacements = {
        "a": ["4"], "e": ["3"], "i": ["1", "!"], "o": ["0"],
        "s": ["5", "$"], "l": ["1"], "g": ["9"], "b": ["8"],
        "z": ["2"], "t": ["7"], "m": ["rn"], "n": ["ri"],
        "cl": ["d"], "vv": ["w"], "nn": ["m"],
    }
    out: set[str] = set()
    for i, ch in enumerate(name):
        for sub in replacements.get(ch, []):
            out.add(name[:i] + sub + name[i + 1:] + "." + tld)
    # multi-char token replacements
    for token, subs in replacements.items():
        if len(token) > 1 and token in name:
            for sub in subs:
                out.add(name.replace(token, sub, 1) + "." + tld)
    return out


def _perm_homoglyph(name: str, tld: str) -> set[str]:
    """Replace chars with Unicode confusables (IDN/Punycode spoofs)."""
    out: set[str] = set()
    for i, ch in enumerate(name):
        for g in HOMOGLYPHS.get(ch, ""):
            if g != ch:
                out.add(name[:i] + g + name[i + 1:] + "." + tld)
    return out


def _perm_vowel_swap(name: str, tld: str) -> set[str]:
    """Swap vowels with other vowels."""
    out: set[str] = set()
    for i, ch in enumerate(name):
        if ch in VOWELS:
            for v in VOWELS:
                if v != ch:
                    out.add(name[:i] + v + name[i + 1:] + "." + tld)
    return out


def _perm_tld_swap(name: str, tld: str, tlds: list[str]) -> set[str]:
    """Swap the TLD to each in the list."""
    return {name + "." + t for t in tlds if t != tld}


def _perm_combosquat(name: str, tld: str) -> set[str]:
    """Prepend/append phishing keywords with hyphens."""
    out: set[str] = set()
    for kw in COMBO_KEYWORDS:
        out.add(f"{name}-{kw}.{tld}")
        out.add(f"{kw}-{name}.{tld}")
        out.add(f"{name}{kw}.{tld}")
        out.add(f"{kw}{name}.{tld}")
    return out


def _perm_hyphenation(name: str, tld: str) -> set[str]:
    """Insert or remove hyphens at each position."""
    out: set[str] = set()
    # insert hyphen
    for i in range(1, len(name)):
        out.add(name[:i] + "-" + name[i:] + "." + tld)
    # remove existing hyphens
    if "-" in name:
        out.add(name.replace("-", "") + "." + tld)
    return out


def _perm_missing_dot(name: str, tld: str) -> set[str]:
    """Target domains where sub-part is collapsed (e.g. wwwgithub.com)."""
    return {
        "www" + name + "." + tld,
        name + "www" + "." + tld,
        "ww" + name + "." + tld,
    }


def _perm_bitsquat(name: str, tld: str) -> set[str]:
    """Single-bit flip on each ASCII char (bitsquatting)."""
    out: set[str] = set()
    for i, ch in enumerate(name):
        code = ord(ch)
        for bit in range(8):
            flipped = code ^ (1 << bit)
            if 32 < flipped < 127 and chr(flipped).isalnum() or chr(flipped) == "-":
                mutated = name[:i] + chr(flipped) + name[i + 1:]
                if mutated != name and all(c.isalnum() or c == "-" for c in mutated):
                    out.add(mutated + "." + tld)
    return out


def permutations(domain: str, tlds: Optional[list[str]] = None) -> list[str]:
    """Generate all candidate lookalike domains and return a sorted, deduped list."""
    if tlds is None:
        tlds = DEFAULT_TLDS
    name, tld = split_domain(domain)
    out: set[str] = set()

    out |= _perm_omission(name, tld)
    out |= _perm_repetition(name, tld)
    out |= _perm_transposition(name, tld)
    out |= _perm_adjacent_key(name, tld)
    out |= _perm_insertion(name, tld)
    out |= _perm_replacement(name, tld)
    out |= _perm_homoglyph(name, tld)
    out |= _perm_vowel_swap(name, tld)
    out |= _perm_tld_swap(name, tld, tlds)
    out |= _perm_combosquat(name, tld)
    out |= _perm_hyphenation(name, tld)
    out |= _perm_missing_dot(name, tld)
    out |= _perm_bitsquat(name, tld)

    # Remove the original domain and any empty / trivially broken entries
    out.discard(domain.lower())
    out.discard("." + tld)
    out = {d for d in out if "." in d and len(d.split(".")[0]) >= 1}
    return sorted(out)


# ---------------------------------------------------------------------------
# IDNA helper
# ---------------------------------------------------------------------------

def to_ascii(domain: str) -> str:
    """Convert a Unicode domain to its ASCII-compatible encoding (IDNA)."""
    try:
        return domain.encode("idna").decode()
    except Exception:
        return domain


# ---------------------------------------------------------------------------
# Minimal stdlib MX lookup via raw UDP DNS query
# ---------------------------------------------------------------------------

def _build_dns_query(name: str, qtype: int = 15) -> bytes:
    """Build a minimal DNS query packet for the given name and query type."""
    txid = random.randint(0, 65535)
    flags = 0x0100  # standard recursive query
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    labels = b""
    for part in name.split("."):
        encoded = part.encode("ascii", errors="replace")
        labels += bytes([len(encoded)]) + encoded
    labels += b"\x00"
    question = labels + struct.pack("!HH", qtype, 1)  # qtype, qclass IN
    return header + question


def has_mx(domain: str, timeout: float = 3.0) -> bool:
    """Return True if domain has at least one MX record (raw DNS over UDP)."""
    try:
        pkt = _build_dns_query(domain, qtype=15)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(pkt, ("8.8.8.8", 53))
        resp = sock.recv(512)
        sock.close()
        # Parse header: ANCOUNT at bytes 6-7
        ancount = struct.unpack("!H", resp[6:8])[0]
        return ancount > 0
    except Exception:
        return False


# ---------------------------------------------------------------------------
# TLS certificate info via stdlib ssl
# ---------------------------------------------------------------------------

@dataclass
class TLSInfo:
    issuer: str = ""
    sans: list[str] = field(default_factory=list)
    not_before: str = ""
    not_after: str = ""
    age_days: int = -1   # -1 = unknown; low value = young cert (phishing signal)
    valid: bool = False


def get_tls_info(host: str, timeout: float = 5.0) -> Optional[TLSInfo]:
    """Fetch TLS certificate details without third-party libs."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(socket.create_connection((host, 443), timeout=timeout),
                              server_hostname=host) as s:
            cert = s.getpeercert()
    except Exception:
        return None

    if not cert:
        return None

    info = TLSInfo(valid=True)

    # Issuer
    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
    info.issuer = issuer_dict.get("organizationName", issuer_dict.get("commonName", ""))

    # SANs
    for kind, val in cert.get("subjectAltName", []):
        if kind == "DNS":
            info.sans.append(val)

    # Dates
    not_before_str = cert.get("notBefore", "")
    not_after_str = cert.get("notAfter", "")
    info.not_before = not_before_str
    info.not_after = not_after_str

    # Age in days
    try:
        import email.utils
        nb = email.utils.parsedate_to_datetime(not_before_str)
        now = __import__("datetime").datetime.utcnow().replace(
            tzinfo=__import__("datetime").timezone.utc)
        info.age_days = (now - nb).days
    except Exception:
        pass

    return info


# ---------------------------------------------------------------------------
# HTTP enrichment
# ---------------------------------------------------------------------------

@dataclass
class HTTPInfo:
    status: int = 0
    title: str = ""
    server: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    login_form: bool = False
    brand_mention: bool = False
    parked: bool = False
    final_url: str = ""


_PARKED_SIGNALS = [
    "this domain is for sale", "buy this domain", "domain parked",
    "godaddy.com", "sedo.com", "dan.com", "afternic.com",
    "namecheap", "expired", "under construction", "coming soon",
    "register4less", "parking", "parked free",
]

_LOGIN_SIGNALS = [
    'type="password"', "type='password'", 'name="password"',
    'name="pass"', 'id="password"', 'autocomplete="current-password"',
]


def fetch_http(host: str, brand_name: str, timeout: float = 6.0) -> HTTPInfo:
    """Fetch a site over HTTP (with HTTPS redirect handling) and extract signals."""
    info = HTTPInfo()
    opener = urllib.request.OpenerDirector()
    # Do NOT add automatic redirect handler so we can track chains manually
    for handler in [urllib.request.UnknownHandler,
                    urllib.request.HTTPHandler,
                    urllib.request.HTTPSHandler]:
        opener.add_handler(handler())

    url = "http://" + host
    chain: list[str] = [url]

    for _ in range(5):  # max 5 redirects
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; clonehunter/2.0; brand-protection)",
                    "Accept": "text/html",
                },
            )
            resp = opener.open(req, timeout=timeout)
            info.status = resp.status
            info.final_url = resp.url if hasattr(resp, "url") else url
            info.server = resp.headers.get("Server", "")
            raw = resp.read(80000).decode("utf-8", "ignore")
            low = raw.lower()

            # Title
            if "<title" in low:
                try:
                    title_raw = low.split("<title", 1)[1].split(">", 1)[1].split("</title")[0]
                    info.title = html.unescape(title_raw).strip()[:120]
                except Exception:
                    pass

            # Login form
            info.login_form = any(sig in low for sig in _LOGIN_SIGNALS)

            # Brand mention
            info.brand_mention = brand_name.lower() in low

            # Parked page detection
            info.parked = any(sig in low for sig in _PARKED_SIGNALS)

            info.redirect_chain = chain
            break
        except urllib.error.HTTPError as e:
            info.status = e.code
            break
        except urllib.error.URLError as e:
            # Could be a redirect we need to follow manually
            reason = str(e.reason)
            if "Location" in reason or "Moved" in reason:
                loc = e.headers.get("Location", "") if hasattr(e, "headers") and e.headers else ""
                if loc:
                    url = loc
                    chain.append(url)
                    continue
            break
        except Exception:
            break

    return info


# ---------------------------------------------------------------------------
# Hit dataclass
# ---------------------------------------------------------------------------

@dataclass
class Hit:
    domain: str
    ip: str = ""
    rdns: str = ""

    # HTTP enrichment
    http: Optional[HTTPInfo] = None

    # TLS enrichment
    tls: Optional[TLSInfo] = None

    # MX enrichment
    has_mx: bool = False

    # Risk
    risk: int = 0
    risk_breakdown: list[tuple[str, int]] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return [f"{label} (+{pts})" for label, pts in self.risk_breakdown]

    @property
    def title(self) -> str:
        return self.http.title if self.http else ""

    @property
    def login(self) -> bool:
        return self.http.login_form if self.http else False

    @property
    def brand(self) -> bool:
        return self.http.brand_mention if self.http else False


# ---------------------------------------------------------------------------
# Risk scoring (0-100, explainable)
# ---------------------------------------------------------------------------

def score(h: Hit, domain: str) -> None:
    """Compute risk score with per-signal explanation; mutates h in place."""
    points: list[tuple[str, int]] = []

    def add(label: str, pts: int) -> None:
        points.append((label, pts))

    host = to_ascii(h.domain)

    # Base: it resolves at all
    add("registered/resolving", 20)

    # IDN/homoglyph - Punycode prefix means non-ASCII chars
    if "xn--" in host:
        add("IDN/homoglyph spoof (Punycode)", 25)

    # Combosquat keyword in name
    name_part = h.domain.split(".")[0].lower()
    matched_kw = [kw for kw in COMBO_KEYWORDS if kw in name_part]
    if matched_kw:
        add(f"phishing keyword(s): {', '.join(matched_kw[:3])}", 10)

    # HTTP enrichment signals
    if h.http:
        if h.http.login_form:
            add("login/password form detected", 20)
        if h.http.brand_mention:
            add("brand name appears in page body", 10)
        if h.http.parked:
            add("parked/for-sale page (deducted)", -10)
        status = h.http.status
        if status in (200, 301, 302):
            add(f"HTTP {status} live response", 5)

    # TLS signals
    if h.tls and h.tls.valid:
        if h.tls.age_days >= 0 and h.tls.age_days < 30:
            add(f"very young TLS cert ({h.tls.age_days}d old - phishing signal)", 20)
        elif h.tls.age_days >= 0 and h.tls.age_days < 90:
            add(f"young TLS cert ({h.tls.age_days}d old)", 10)
        # Let's Encrypt is often abused by phishers
        if h.tls.issuer and "let's encrypt" in h.tls.issuer.lower():
            add("Let's Encrypt cert (common in phishing)", 5)

    # MX record - can receive mail (spear-phishing, impersonation)
    if h.has_mx:
        add("MX record present - can receive email", 15)

    total = sum(p for _, p in points)
    h.risk = max(0, min(100, total))
    h.risk_breakdown = points


# ---------------------------------------------------------------------------
# Per-domain check
# ---------------------------------------------------------------------------

def check(
    domain: str,
    brand: str,
    do_http: bool,
    timeout_dns: float = 3.0,
    timeout_http: float = 6.0,
    timeout_tls: float = 5.0,
    timeout_mx: float = 3.0,
) -> Optional[Hit]:
    """Resolve a candidate and optionally enrich; return None if not live."""
    host = to_ascii(domain)
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return None

    h = Hit(domain=domain, ip=ip)

    # Reverse DNS
    try:
        h.rdns = socket.gethostbyaddr(ip)[0]
    except Exception:
        h.rdns = ""

    if do_http:
        brand_name = brand.split(".")[0]

        # HTTP fetch
        h.http = fetch_http(host, brand_name, timeout=timeout_http)

        # TLS info
        h.tls = get_tls_info(host, timeout=timeout_tls)

        # MX check
        h.has_mx = has_mx(domain, timeout=timeout_mx)

    score(h, brand)
    return h


# ---------------------------------------------------------------------------
# Scan orchestrator
# ---------------------------------------------------------------------------

def scan(
    domain: str,
    do_http: bool,
    max_n: int,
    workers: int = 20,
    allowlist: set[str] | None = None,
    tlds: list[str] | None = None,
) -> list[Hit]:
    """Generate candidates, filter allowlist, resolve + enrich concurrently."""
    cands = permutations(domain, tlds=tlds)
    if allowlist:
        cands = [c for c in cands if c not in allowlist]
    cands = cands[:max_n]

    hits: list[Hit] = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(check, d, domain, do_http): d for d in cands}
        for fut in cf.as_completed(futures):
            try:
                h = fut.result()
                if h:
                    hits.append(h)
            except Exception:
                pass

    return sorted(hits, key=lambda x: x.risk, reverse=True)


# ---------------------------------------------------------------------------
# HTML rogues' gallery (self-contained)
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """\
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>clonehunter - {domain_esc}</title>
<style>
:root{{--bg:#0d1117;--surface:#161b22;--border:#30363d;--text:#e6edf3;
  --muted:#8b949e;--red:#f85149;--orange:#d29922;--green:#3fb950;
  --purple:#a371f7;--link:#58a6ff}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;
  background:var(--bg);color:var(--text);padding:2rem 1.5rem;font-size:14px}}
header{{margin-bottom:2rem}}
h1{{font-size:1.75rem;font-weight:700;color:var(--purple)}}
h1 span{{color:var(--text);font-weight:400}}
.meta{{color:var(--muted);margin-top:.4rem;font-size:.875rem}}
.summary{{display:flex;gap:1.5rem;margin:1.5rem 0;flex-wrap:wrap}}
.card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;
  padding:.75rem 1.25rem;min-width:120px}}
.card .num{{font-size:1.5rem;font-weight:700;color:var(--purple)}}
.card .lbl{{font-size:.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}}
table{{width:100%;border-collapse:collapse;background:var(--surface);
  border:1px solid var(--border);border-radius:8px;overflow:hidden}}
th{{background:#1c2128;color:var(--muted);text-transform:uppercase;
  font-size:.7rem;letter-spacing:.08em;padding:.6rem .8rem;text-align:left;
  border-bottom:1px solid var(--border)}}
td{{padding:.55rem .8rem;border-bottom:1px solid var(--border);vertical-align:top}}
tr:last-child td{{border-bottom:none}}
tr.crit{{background:rgba(248,81,73,.07)}}
tr.high{{background:rgba(210,153,34,.07)}}
.badge{{display:inline-block;border-radius:4px;padding:1px 6px;font-size:.7rem;
  font-weight:600;margin-right:3px}}
.badge-crit{{background:rgba(248,81,73,.2);color:var(--red)}}
.badge-high{{background:rgba(210,153,34,.2);color:var(--orange)}}
.badge-low{{background:rgba(63,185,80,.15);color:var(--green)}}
.risk-num{{font-weight:700;font-size:1rem}}
.score-crit{{color:var(--red)}}
.score-high{{color:var(--orange)}}
.score-low{{color:var(--green)}}
.domain-cell{{font-family:ui-monospace,monospace;font-size:.85rem;word-break:break-all}}
.reason-list{{font-size:.75rem;color:var(--muted)}}
.reason-list li{{margin-bottom:2px}}
.tls-info{{font-size:.7rem;color:var(--muted);margin-top:3px}}
.flag{{display:inline-block;margin-right:2px}}
footer{{margin-top:2rem;color:var(--muted);font-size:.75rem;text-align:center}}
a{{color:var(--link);text-decoration:none}}
</style>
</head>
<body>
<header>
  <h1>clonehunter <span>- lookalike report for <code>{domain_esc}</code></span></h1>
  <p class="meta">Generated {ts} - {total} live lookalike domains found from {candidates} candidates checked</p>
</header>
<div class="summary">
  <div class="card"><div class="num score-crit">{n_crit}</div><div class="lbl">Critical (70+)</div></div>
  <div class="card"><div class="num score-high">{n_high}</div><div class="lbl">High (50-69)</div></div>
  <div class="card"><div class="num">{n_low}</div><div class="lbl">Low (&lt;50)</div></div>
  <div class="card"><div class="num">{n_mx}</div><div class="lbl">MX (can email)</div></div>
  <div class="card"><div class="num">{n_login}</div><div class="lbl">Login forms</div></div>
</div>
<table>
<tr>
  <th>risk</th>
  <th>domain</th>
  <th>IP / rDNS</th>
  <th>HTTP / TLS</th>
  <th>flags</th>
  <th>signals</th>
</tr>
{rows}
</table>
<footer>clonehunter - brand-protection and threat-intelligence tooling
| <a href="https://github.com/Halting24/clonehunter">github.com/Halting24/clonehunter</a></footer>
</body>
</html>
"""


def _risk_cls(r: int) -> str:
    if r >= 70:
        return "crit"
    if r >= 50:
        return "high"
    return "low"


def write_html(domain: str, hits: list[Hit], path: Path, candidates_count: int = 0) -> None:
    import datetime

    ts = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    rows_html = ""
    for h in hits:
        rc = _risk_cls(h.risk)
        score_cls = f"score-{rc}"
        row_cls = "crit" if rc == "crit" else ("high" if rc == "high" else "")

        # Flags
        flags = ""
        if h.login:
            flags += '<span class="flag" title="Login form detected">&#128274;</span>'
        if h.brand:
            flags += '<span class="flag" title="Brand name in page">&#127991;</span>'
        if h.has_mx:
            flags += '<span class="flag" title="Has MX record">&#128140;</span>'
        if h.tls and h.tls.valid:
            flags += '<span class="flag" title="TLS certificate found">&#128274;</span>'

        # HTTP / TLS cell
        http_tls = ""
        if h.http:
            status_color = "var(--green)" if h.http.status == 200 else "var(--orange)"
            http_tls += f'<div>HTTP {h.http.status}</div>'
            if h.http.server:
                http_tls += f'<div style="font-size:.7rem;color:var(--muted)">Server: {html.escape(h.http.server[:40])}</div>'
        if h.tls and h.tls.valid:
            age_label = f"{h.tls.age_days}d old" if h.tls.age_days >= 0 else "age unknown"
            color = "var(--red)" if h.tls.age_days >= 0 and h.tls.age_days < 30 else "var(--muted)"
            http_tls += f'<div class="tls-info" style="color:{color}">TLS: {html.escape(h.tls.issuer[:40])} ({age_label})</div>'

        # IP cell
        ip_cell = html.escape(h.ip)
        if h.rdns:
            ip_cell += f'<br><span style="font-size:.7rem;color:var(--muted)">{html.escape(h.rdns[:50])}</span>'

        # Reasons
        reason_items = "".join(
            f"<li>{html.escape(r)}</li>"
            for r in h.reasons
        )
        reasons_html = f'<ul class="reason-list">{reason_items}</ul>'

        title_html = ""
        if h.title:
            title_html = f'<div style="font-size:.75rem;color:var(--muted);margin-top:3px">"{html.escape(h.title[:80])}"</div>'

        rows_html += (
            f"<tr class='{row_cls}'>"
            f"<td><span class='risk-num {score_cls}'>{h.risk}</span>"
            f"<br><span class='badge badge-{rc}'>{rc.upper()}</span></td>"
            f"<td class='domain-cell'>{html.escape(h.domain)}{title_html}</td>"
            f"<td>{ip_cell}</td>"
            f"<td>{http_tls}</td>"
            f"<td>{flags}</td>"
            f"<td>{reasons_html}</td>"
            f"</tr>\n"
        )

    n_crit = sum(1 for h in hits if h.risk >= 70)
    n_high = sum(1 for h in hits if 50 <= h.risk < 70)
    n_low = sum(1 for h in hits if h.risk < 50)
    n_mx = sum(1 for h in hits if h.has_mx)
    n_login = sum(1 for h in hits if h.login)

    html_out = _HTML_TEMPLATE.format(
        domain_esc=html.escape(domain),
        ts=ts,
        total=len(hits),
        candidates=candidates_count or "?",
        n_crit=n_crit,
        n_high=n_high,
        n_low=n_low,
        n_mx=n_mx,
        n_login=n_login,
        rows=rows_html,
    )
    path.write_text(html_out, encoding="utf-8")
    print(f"HTML rogues gallery -> {path}")


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

def write_json(hits: list[Hit], path: Path) -> None:
    def hit_to_dict(h: Hit) -> dict:
        d: dict = {
            "domain": h.domain,
            "risk": h.risk,
            "ip": h.ip,
            "rdns": h.rdns,
            "has_mx": h.has_mx,
            "signals": h.risk_breakdown,
        }
        if h.http:
            d["http"] = {
                "status": h.http.status,
                "title": h.http.title,
                "server": h.http.server,
                "redirect_chain": h.http.redirect_chain,
                "login_form": h.http.login_form,
                "brand_mention": h.http.brand_mention,
                "parked": h.http.parked,
                "final_url": h.http.final_url,
            }
        if h.tls:
            d["tls"] = {
                "issuer": h.tls.issuer,
                "sans": h.tls.sans,
                "not_before": h.tls.not_before,
                "not_after": h.tls.not_after,
                "age_days": h.tls.age_days,
                "valid": h.tls.valid,
            }
        return d

    payload = [hit_to_dict(h) for h in hits]
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"JSON output -> {path}")


# ---------------------------------------------------------------------------
# CSV output
# ---------------------------------------------------------------------------

def write_csv(hits: list[Hit], path: Path) -> None:
    fieldnames = [
        "risk", "domain", "ip", "rdns", "has_mx",
        "http_status", "title", "server", "login_form", "brand_mention", "parked",
        "tls_issuer", "tls_age_days", "signals",
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for h in hits:
            w.writerow({
                "risk": h.risk,
                "domain": h.domain,
                "ip": h.ip,
                "rdns": h.rdns,
                "has_mx": h.has_mx,
                "http_status": h.http.status if h.http else "",
                "title": h.http.title if h.http else "",
                "server": h.http.server if h.http else "",
                "login_form": h.http.login_form if h.http else "",
                "brand_mention": h.http.brand_mention if h.http else "",
                "parked": h.http.parked if h.http else "",
                "tls_issuer": h.tls.issuer if h.tls else "",
                "tls_age_days": h.tls.age_days if h.tls else "",
                "signals": "; ".join(f"{l}:{p}" for l, p in h.risk_breakdown),
            })
    print(f"CSV output -> {path}")


# ---------------------------------------------------------------------------
# Terminal report
# ---------------------------------------------------------------------------

def report(domain: str, hits: list[Hit]) -> None:
    """Pretty-print results to terminal using rich if available, else plain text."""
    try:
        from rich.console import Console
        from rich.table import Table
        from rich.text import Text

        con = Console()
        n_crit = sum(1 for h in hits if h.risk >= 70)
        n_high = sum(1 for h in hits if 50 <= h.risk < 70)
        con.print(
            f"[bold magenta]clonehunter[/] [dim]-[/] {html.escape(domain)} "
            f"[dim]-[/] [bold red]{len(hits)} live lookalikes[/] "
            f"([red]{n_crit} critical[/], [yellow]{n_high} high[/])"
        )

        t = Table(header_style="bold dim", show_lines=False, expand=True)
        t.add_column("Risk", width=5)
        t.add_column("Domain", min_width=28)
        t.add_column("IP", width=16)
        t.add_column("Flags", width=6)
        t.add_column("Title/TLS", min_width=22)
        t.add_column("Top signals")

        for h in hits[:50]:
            col = "red" if h.risk >= 70 else "yellow" if h.risk >= 50 else "white"
            flags = ""
            if h.login:
                flags += "[b]PW[/b]"
            if h.has_mx:
                flags += "[b]MX[/b]"
            if h.tls and h.tls.valid:
                flags += "[b]TLS[/b]"

            extra = ""
            if h.title:
                extra = h.title[:40]
            elif h.tls and h.tls.valid and h.tls.age_days >= 0:
                extra = f"cert {h.tls.age_days}d old"

            top_signals = ", ".join(
                label for label, _ in h.risk_breakdown[:3]
            )
            t.add_row(
                f"[{col}]{h.risk}[/]",
                h.domain,
                h.ip,
                flags,
                extra,
                top_signals,
            )
        con.print(t)
    except ImportError:
        # Plain text fallback
        print(f"clonehunter - {domain} - {len(hits)} live lookalikes")
        for h in hits:
            flags = ("PW " if h.login else "") + ("MX " if h.has_mx else "")
            print(f"{h.risk:3}  {h.domain:35} {h.ip:18} {flags:<6} {'; '.join(r for r, _ in h.risk_breakdown[:3])}")


# ---------------------------------------------------------------------------
# Takedown view
# ---------------------------------------------------------------------------

def report_takedown(hits: list[Hit]) -> None:
    """Print highest-risk domains formatted for a takedown / abuse report."""
    try:
        from rich.console import Console
        from rich.panel import Panel
        con = Console()
        con.print("\n[bold red]TAKEDOWN VIEW - highest risk domains[/]")
        for i, h in enumerate(hits[:20], 1):
            col = "red" if h.risk >= 70 else "yellow"
            lines = [f"Domain:  {h.domain}", f"IP:      {h.ip}"]
            if h.rdns:
                lines.append(f"rDNS:    {h.rdns}")
            if h.has_mx:
                lines.append("MX:      yes (can receive mail)")
            if h.tls and h.tls.valid:
                lines.append(f"TLS:     {h.tls.issuer} (cert age: {h.tls.age_days}d)")
            for label, pts in h.risk_breakdown:
                lines.append(f"  + {label} (+{pts})")
            con.print(Panel("\n".join(lines),
                            title=f"[{col}]#{i} Risk {h.risk}[/]",
                            border_style=col))
    except ImportError:
        print("\n--- TAKEDOWN VIEW ---")
        for i, h in enumerate(hits[:20], 1):
            print(f"\n#{i}  {h.domain}  Risk {h.risk}")
            print(f"    IP: {h.ip}" + (f"  rDNS: {h.rdns}" if h.rdns else ""))
            for label, pts in h.risk_breakdown:
                print(f"    + {label} (+{pts})")


# ---------------------------------------------------------------------------
# Allowlist loader
# ---------------------------------------------------------------------------

def load_allowlist(path_str: str) -> set[str]:
    p = Path(path_str)
    if not p.exists():
        print(f"[warn] allowlist file not found: {path_str}", file=sys.stderr)
        return set()
    lines = {line.strip().lower() for line in p.read_text().splitlines()}
    lines.discard("")
    return lines


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="clonehunter",
        description="Hunt phishing clones and lookalike domains of a brand.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    # permute subcommand
    pm = sub.add_parser("permute", help="list all candidate lookalike domains")
    pm.add_argument("domain")
    pm.add_argument("--tlds", help="comma-separated TLD list to check (overrides defaults)")

    # scan subcommand
    sc = sub.add_parser("scan", help="check which lookalikes are live + risky")
    sc.add_argument("domain")
    sc.add_argument(
        "--http", action="store_true",
        help="enable deep HTTP/TLS/MX enrichment (fetches each live site)",
    )
    sc.add_argument(
        "--max", type=int, default=300,
        help="cap number of candidates to check (default 300)",
    )
    sc.add_argument(
        "--concurrency", type=int, default=20,
        help="max parallel workers (default 20)",
    )
    sc.add_argument(
        "--tlds", help="comma-separated TLD list to check (overrides defaults)",
    )
    sc.add_argument("--out", help="write HTML rogues gallery to this file")
    sc.add_argument("--json", dest="json_out", help="write JSON results to this file")
    sc.add_argument("--csv", dest="csv_out", help="write CSV results to this file")
    sc.add_argument(
        "--allowlist",
        help="path to a text file of domains to exclude (one per line)",
    )
    sc.add_argument(
        "--takedown", action="store_true",
        help="show a takedown-formatted view of the highest-risk domains",
    )

    args = p.parse_args(argv)

    # Parse optional TLD override
    tld_list = None
    if hasattr(args, "tlds") and args.tlds:
        tld_list = [t.strip() for t in args.tlds.split(",") if t.strip()]

    if args.cmd == "permute":
        cands = permutations(args.domain, tlds=tld_list)
        for d in cands:
            print(d)
        print(f"\n{len(cands)} candidates generated.", file=sys.stderr)
        return 0

    # Load allowlist
    allowlist: set[str] = set()
    if args.allowlist:
        allowlist = load_allowlist(args.allowlist)
        if allowlist:
            print(f"[info] allowlist loaded: {len(allowlist)} domains excluded", file=sys.stderr)

    # Run scan
    all_cands = permutations(args.domain, tlds=tld_list)
    filtered = [c for c in all_cands if c not in allowlist]
    checked = filtered[: args.max]
    print(
        f"[info] {len(all_cands)} candidates generated, "
        f"{len(filtered)} after allowlist, "
        f"checking {len(checked)} (--max {args.max})",
        file=sys.stderr,
    )

    hits = scan(
        args.domain,
        do_http=args.http,
        max_n=args.max,
        workers=args.concurrency,
        allowlist=allowlist,
        tlds=tld_list,
    )

    report(args.domain, hits)

    if getattr(args, "takedown", False):
        report_takedown(hits)

    if args.out:
        write_html(args.domain, hits, Path(args.out), candidates_count=len(checked))
    if args.json_out:
        write_json(hits, Path(args.json_out))
    if args.csv_out:
        write_csv(hits, Path(args.csv_out))

    return 1 if any(h.risk >= 70 for h in hits) else 0


if __name__ == "__main__":
    raise SystemExit(main())
