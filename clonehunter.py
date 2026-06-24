#!/usr/bin/env python3
"""
clonehunter — hunt phishing clones of any brand.

Given a domain, it generates the lookalikes an attacker would register
(typosquats, homoglyph/IDN spoofs, TLD swaps, "secure-brand" combosquats),
checks which ones are actually live, optionally fetches them to spot fake login
pages, and builds a visual "rogues' gallery" HTML report.

    clonehunter permute paypal.com                 # just list the candidates
    clonehunter scan github.com --http --out report.html

Brand-protection / threat-intel tooling — find the phishing site before your
users do.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import html
import socket
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

HOMOGLYPHS = {
    "a": "àáаä", "e": "ееéё", "o": "оο0ø", "i": "і1lí", "l": "1ıłі",
    "c": "сç", "p": "р", "g": "9", "s": "ѕ5", "n": "ո", "u": "υս",
    "y": "у", "b": "6", "h": "һ", "k": "κ", "x": "х", "d": "ԁ",
}
ADJ = {"q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "rygf", "y": "tuhg",
       "u": "yijh", "i": "uokj", "o": "iplk", "p": "ol", "a": "qwsz", "s": "awedxz",
       "d": "serfcx", "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb", "j": "huikmn",
       "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
       "b": "vghn", "n": "bhjm", "m": "njk"}
TLDS = ["com", "net", "org", "co", "io", "app", "xyz", "info", "online", "site", "live"]
COMBO = ["secure", "login", "account", "verify", "support", "signin", "billing", "update", "auth"]


def split(domain: str) -> tuple[str, str]:
    name, _, tld = domain.strip().lower().partition(".")
    return name, tld or "com"


def permutations(domain: str) -> list[str]:
    name, tld = split(domain)
    out: set[str] = set()
    # omission, repetition, transposition, adjacent-key replacement, insertion
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:] + "." + tld)                      # omission
        out.add(name[:i] + name[i] + name[i] + name[i:] + "." + tld)      # repetition
        if i + 1 < len(name):
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:] + "." + tld)  # transposition
        for r in ADJ.get(name[i], ""):
            out.add(name[:i] + r + name[i + 1:] + "." + tld)              # adjacent key
    # homoglyph / IDN spoofs
    for i, ch in enumerate(name):
        for g in HOMOGLYPHS.get(ch, ""):
            out.add(name[:i] + g + name[i + 1:] + "." + tld)
    # TLD swaps + combosquats
    for t in TLDS:
        if t != tld:
            out.add(f"{name}.{t}")
    for c in COMBO:
        out.add(f"{name}-{c}.{tld}")
        out.add(f"{c}-{name}.{tld}")
    out.discard(domain.lower())
    return sorted(out)


@dataclass
class Hit:
    domain: str
    ip: str = ""
    title: str = ""
    login: bool = False
    brand: bool = False
    risk: int = 0
    reasons: tuple = ()


def to_ascii(domain: str) -> str:
    try:
        return domain.encode("idna").decode()
    except Exception:
        return domain


def check(domain: str, brand: str, do_http: bool) -> Hit | None:
    host = to_ascii(domain)
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return None                                   # not registered / no DNS
    h = Hit(domain=domain, ip=ip)
    reasons = ["resolves to " + ip]
    if "xn--" in host:
        reasons.append("IDN/homoglyph spoof")
    if do_http:
        try:
            req = urllib.request.Request("http://" + host,
                                         headers={"User-Agent": "clonehunter/1.0"})
            body = urllib.request.urlopen(req, timeout=6).read(60000).decode("utf-8", "ignore")
            low = body.lower()
            if "<title" in low:
                h.title = html.unescape(low.split("<title", 1)[1].split(">", 1)[1].split("</title")[0]).strip()[:80]
            h.login = any(k in low for k in ('type="password"', "type='password'", "name=\"password\""))
            h.brand = brand.split(".")[0] in low
            if h.login:
                reasons.append("has a login form")
            if h.brand:
                reasons.append("mentions the brand")
        except Exception:
            pass
    risk = 30
    if "xn--" in host:
        risk += 30
    if h.login:
        risk += 25
    if h.brand:
        risk += 20
    if any(c in domain for c in COMBO):
        risk += 10; reasons.append("phishing keyword in name")
    h.risk = min(100, risk)
    h.reasons = tuple(reasons)
    return h


def scan(domain: str, do_http: bool, max_n: int, workers: int = 40) -> list[Hit]:
    cands = permutations(domain)[:max_n]
    hits: list[Hit] = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for h in ex.map(lambda d: check(d, domain, do_http), cands):
            if h:
                hits.append(h)
    return sorted(hits, key=lambda x: x.risk, reverse=True)


def write_html(domain: str, hits: list[Hit], path: Path):
    rows = "".join(
        f"<tr class='{'hi' if h.risk>=70 else 'mid' if h.risk>=50 else ''}'>"
        f"<td><b>{h.risk}</b></td><td>{html.escape(h.domain)}</td>"
        f"<td>{h.ip}</td><td>{'🔑' if h.login else ''}{'🏷️' if h.brand else ''}</td>"
        f"<td>{html.escape(h.title)}</td><td>{html.escape(', '.join(h.reasons))}</td></tr>"
        for h in hits)
    path.write_text(f"""<!doctype html><meta charset=utf-8>
<title>clonehunter · {html.escape(domain)}</title>
<style>body{{font-family:ui-sans-serif,system-ui;background:#0d1117;color:#e6edf3;margin:2rem}}
h1{{color:#7c4dff}}table{{border-collapse:collapse;width:100%}}td,th{{padding:.5rem .7rem;border-bottom:1px solid #30363d;text-align:left}}
tr.hi{{background:#3d1418}}tr.mid{{background:#3a2f12}}th{{color:#8b949e}}</style>
<h1>🎣 clonehunter — lookalikes of <code>{html.escape(domain)}</code></h1>
<p>{len(hits)} live lookalike domains found.</p>
<table><tr><th>risk</th><th>domain</th><th>IP</th><th>flags</th><th>page title</th><th>why</th></tr>
{rows}</table>""")
    print(f"rogues' gallery -> {path}")


def report(domain: str, hits: list[Hit]):
    try:
        from rich.console import Console
        from rich.table import Table
        con = Console()
        con.print(f"[bold]clonehunter[/] · {html.escape(domain)} · "
                  f"[red]{len(hits)} live lookalikes[/]")
        t = Table(header_style="bold")
        for c in ("risk", "domain", "IP", "flags", "why"):
            t.add_column(c)
        for h in hits[:25]:
            col = "red" if h.risk >= 70 else "yellow" if h.risk >= 50 else "white"
            flags = ("🔑" if h.login else "") + ("🏷️" if h.brand else "")
            t.add_row(f"[{col}]{h.risk}[/]", h.domain, h.ip, flags, ", ".join(h.reasons[:3]))
        con.print(t)
    except ImportError:
        for h in hits:
            print(f"{h.risk:3} {h.domain:30} {h.ip:16} {', '.join(h.reasons)}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="clonehunter",
                                description="Hunt phishing clones / lookalike domains of a brand.")
    sub = p.add_subparsers(dest="cmd", required=True)
    pm = sub.add_parser("permute", help="list candidate lookalike domains")
    pm.add_argument("domain")
    sc = sub.add_parser("scan", help="check which lookalikes are live + risky")
    sc.add_argument("domain")
    sc.add_argument("--http", action="store_true", help="fetch live sites (login-form / brand checks)")
    sc.add_argument("--max", type=int, default=300, help="cap candidates checked")
    sc.add_argument("--out", help="write an HTML rogues' gallery report")
    args = p.parse_args(argv)

    if args.cmd == "permute":
        for d in permutations(args.domain):
            print(d)
        return 0
    hits = scan(args.domain, args.http, args.max)
    report(args.domain, hits)
    if args.out:
        write_html(args.domain, hits, Path(args.out))
    return 1 if any(h.risk >= 70 for h in hits) else 0


if __name__ == "__main__":
    raise SystemExit(main())
