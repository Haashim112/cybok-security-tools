#!/usr/bin/env python3
"""
Phishing Email Analyser
-----------------------
Reads a saved email (.eml file) and checks it for common phishing signs:

  Headers      SPF / DKIM / DMARC results, Reply-To and Return-Path that
               don't match the sender, display names that pretend to be
               someone else
  Links        link text that shows a different site to where it really
               goes, raw IP addresses, URL shorteners, punycode, lookalike
               domains (e.g. paypa1.com), plain http
  Body         urgency and pressure wording, requests for passwords or
               bank details
  Attachments  risky file types (.exe, .html, .iso, macro Office files)
               and double extensions (invoice.pdf.exe)

Each finding adds to a risk score and the email gets a verdict. Findings
are mapped to MITRE ATT&CK: T1566 Phishing (.001 attachment, .002 link)
and T1656 Impersonation.

Usage:
    python3 phish_analyser.py samples/hmrc_refund.eml
    python3 phish_analyser.py samples/*.eml
    python3 phish_analyser.py email.eml --json report.json

To test on a real email: in Apple Mail choose File > Save As > Raw Message
Source; in Gmail choose the three dots > Download message.
"""

import argparse
import email
import ipaddress
import json
import re
import sys
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# Brands that are often impersonated, and their real domains
BRANDS = {
    "paypal": ["paypal.com", "paypal.co.uk"],
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk"],
    "hmrc": ["hmrc.gov.uk", "gov.uk"],
    "royalmail": ["royalmail.com"],
    "dvla": ["dvla.gov.uk", "gov.uk"],
    "netflix": ["netflix.com"],
    "dhl": ["dhl.com", "dhl.co.uk"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "hsbc": ["hsbc.co.uk", "hsbc.com"],
    "natwest": ["natwest.com"],
    "lloyds": ["lloydsbank.com", "lloydsbank.co.uk"],
}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy"}

URGENCY = [
    r"urgent", r"immediately", r"within 24 hours", r"within 48 hours",
    r"account (?:has been |will be )?(?:suspended|locked|closed|disabled)",
    r"verify your (?:account|identity|details)", r"final (?:notice|warning|reminder)",
    r"unusual (?:sign-in|activity|login)", r"action required", r"expires? today",
    r"failure to", r"you have been selected", r"claim your",
]
CREDENTIAL_ASKS = [
    r"(?:confirm|enter|update|provide) your (?:password|login|card|bank|payment)",
    r"sort code", r"card number", r"\bcvv\b", r"security code", r"one[- ]time (?:code|passcode)",
]
RISKY_EXT = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar",
             ".iso", ".img", ".lnk", ".hta", ".html", ".htm", ".svg",
             ".docm", ".xlsm", ".pptm", ".one"}
ARCHIVE_EXT = {".zip", ".rar", ".7z"}

TWO_PART_SUFFIXES = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "co.jp"}


# ------------------------------------------------------------------ helpers
def registered_domain(host: str) -> str:
    """Rough 'example.co.uk' from 'login.example.co.uk' (no public suffix list)."""
    host = (host or "").lower().strip(".").split(":")[0]
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def addr_domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def brand_lookalike(host: str):
    """Return the brand a domain is pretending to be, or None."""
    reg = registered_domain(host)
    real = {d for ds in BRANDS.values() for d in ds}
    if reg in real:
        return None
    label = reg.split(".")[0]
    tokens = [label.replace("-", "")] + label.split("-")
    whole = host.lower().replace("-", "").replace(".", "")
    for brand in BRANDS:
        if brand in whole:                       # e.g. paypal.secure-login.com
            return brand
        for t in tokens:                         # e.g. paypa1.com, paypa1-security.com
            if len(t) >= 4 and levenshtein(t, brand) <= 1:
                return brand
    return None


def brand_name(brand: str) -> str:
    return {"paypal": "PayPal", "royalmail": "Royal Mail"}.get(
        brand, brand.upper() if len(brand) <= 4 else brand.title())


class LinkParser(HTMLParser):
    """Collect (href, visible text) pairs from HTML."""

    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
            self._href = None


# ------------------------------------------------------------------ analyser
class Report:
    def __init__(self, path):
        self.path = path
        self.findings = []   # (category, severity points, message, attack id)
        self.info = {}

    def add(self, category, points, message, attack="T1566"):
        self.findings.append({"category": category, "points": points,
                              "message": message, "attack": attack})

    @property
    def score(self):
        return sum(f["points"] for f in self.findings)

    @property
    def verdict(self):
        if self.score >= 8:
            return "LIKELY PHISHING"
        if self.score >= 4:
            return "SUSPICIOUS"
        return "LOW RISK"


def check_headers(msg, r: Report):
    from_name, from_addr = parseaddr(msg.get("From", ""))
    from_dom = addr_domain(from_addr)
    r.info.update(subject=msg.get("Subject", ""), from_name=from_name,
                  from_addr=from_addr, to=msg.get("To", ""), date=msg.get("Date", ""))

    # SPF / DKIM / DMARC from Authentication-Results
    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", [])).lower()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(mech + r"=(\w+)", auth)
        result = m.group(1) if m else "missing"
        r.info[mech] = result
        if result in ("fail", "softfail", "permerror"):
            r.add("Headers", 3, f"{mech.upper()} check result is '{result}'")
        elif result in ("none", "missing", "neutral", "temperror"):
            r.add("Headers", 1, f"{mech.upper()} result is '{result}' (sender not verified)")

    # Reply-To / Return-Path mismatch
    _, reply_to = parseaddr(msg.get("Reply-To", ""))
    if reply_to and registered_domain(addr_domain(reply_to)) != registered_domain(from_dom):
        r.add("Headers", 3, f"Reply-To ({reply_to}) goes to a different domain than From ({from_addr})")
    _, ret = parseaddr(msg.get("Return-Path", ""))
    if ret and registered_domain(addr_domain(ret)) != registered_domain(from_dom):
        r.add("Headers", 2, f"Return-Path ({ret}) does not match the From domain")

    # Display name tricks
    if "@" in from_name and addr_domain(from_name.strip("<>\"' ")) != from_dom:
        r.add("Headers", 3, f"Display name shows a different email address: '{from_name}'")
    for brand, real in BRANDS.items():
        if brand in from_name.lower().replace(" ", "") and registered_domain(from_dom) not in real:
            r.add("Headers", 3, f"Display name claims to be {brand_name(brand)} but email is from {from_dom}",
                  "T1656")
            break
    lookalike = brand_lookalike(from_dom) if from_dom else None
    if lookalike:
        r.add("Headers", 3, f"Sender domain {from_dom} looks like {brand_name(lookalike)} but is not theirs", "T1656")

    # Received chain (for the report only)
    r.info["hops"] = len(msg.get_all("Received", []))


def get_bodies(msg):
    text, html = [], []
    for part in msg.walk():
        if part.get_content_maintype() == "multipart" or part.get_filename():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, KeyError):
            content = part.get_payload(decode=True).decode("utf-8", "ignore")
        if ctype == "text/plain":
            text.append(content)
        elif ctype == "text/html":
            html.append(content)
    return "\n".join(text), "\n".join(html)


def check_links(text, html, r: Report):
    links = []
    if html:
        p = LinkParser()
        p.feed(html)
        links.extend(p.links)
    for url in re.findall(r"https?://[^\s<>\"')]+", text):
        links.append((url, ""))
    seen = set()
    r.info["links"] = []
    for href, shown in links:
        if not href.lower().startswith(("http://", "https://")) or href in seen:
            continue
        seen.add(href)
        host = urlparse(href).hostname or ""
        r.info["links"].append(href)

        shown_url = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", shown.lower())
        if shown_url and registered_domain(shown_url.group(1)) != registered_domain(host):
            r.add("Links", 4, f"Link text shows '{shown_url.group(1)}' but really goes to '{host}'",
                  "T1566.002")
        if is_ip(host):
            r.add("Links", 3, f"Link uses a raw IP address: {href}")
        if registered_domain(host) in SHORTENERS:
            r.add("Links", 2, f"Link uses a URL shortener to hide where it goes: {href}")
        if "xn--" in host:
            try:
                shown_as = host.encode().decode("idna")
            except UnicodeError:
                shown_as = host
            r.add("Links", 3, f"Link uses punycode lookalike characters: {host} displays as '{shown_as}'",
                  "T1566.002")
        if "@" in urlparse(href).netloc:
            r.add("Links", 3, f"Link hides the real host after an '@': {href}")
        brand = brand_lookalike(host)
        if brand:
            r.add("Links", 3, f"Link domain {host} pretends to be {brand_name(brand)}", "T1566.002")
        if href.lower().startswith("http://"):
            r.add("Links", 1, f"Link is not encrypted (http): {href}")


def check_body(text, html, r: Report):
    plain = text + " " + re.sub(r"<[^>]+>", " ", html)
    plain = re.sub(r"\s+", " ", plain).lower()
    hits = sorted({m.group(0) for pat in URGENCY for m in re.finditer(pat, plain)})
    if hits:
        r.add("Body", min(len(hits), 3), f"Urgency / pressure wording: {', '.join(hits)}")
    asks = sorted({m.group(0) for pat in CREDENTIAL_ASKS for m in re.finditer(pat, plain)})
    if asks:
        r.add("Body", 3, f"Asks for sensitive details: {', '.join(asks)}")
    if re.search(r"dear (?:customer|user|client|member|sir/madam|account holder)", plain):
        r.add("Body", 1, "Generic greeting instead of your name")


def check_attachments(msg, r: Report):
    r.info["attachments"] = []
    for part in msg.walk():
        name = part.get_filename()
        if not name:
            continue
        r.info["attachments"].append(name)
        low = name.lower()
        ext = "." + low.rsplit(".", 1)[-1] if "." in low else ""
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.\w{2,4}$", low):
            r.add("Attachments", 4, f"Double extension hides the real file type: {name}", "T1566.001")
        elif ext in RISKY_EXT:
            r.add("Attachments", 4, f"Risky attachment type ({ext}): {name}", "T1566.001")
        elif ext in ARCHIVE_EXT:
            r.add("Attachments", 2, f"Archive attachment could hide malware: {name}", "T1566.001")


def analyse(path) -> Report:
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    r = Report(path)
    check_headers(msg, r)
    text, html = get_bodies(msg)
    check_links(text, html, r)
    check_body(text, html, r)
    check_attachments(msg, r)
    return r


def print_report(r: Report):
    i = r.info
    print("=" * 70)
    print(f"File     : {r.path}")
    print(f"Subject  : {i.get('subject')}")
    print(f"From     : {i.get('from_name')} <{i.get('from_addr')}>")
    print(f"Auth     : SPF={i.get('spf')}  DKIM={i.get('dkim')}  DMARC={i.get('dmarc')}")
    print(f"Links    : {len(i.get('links', []))}   Attachments: {', '.join(i.get('attachments')) or 'none'}")
    print("-" * 70)
    if not r.findings:
        print("  No phishing indicators found.")
    for cat in ("Headers", "Links", "Body", "Attachments"):
        for f in [f for f in r.findings if f["category"] == cat]:
            print(f"  [+{f['points']}] {cat:<11} {f['message']}")
    print("-" * 70)
    print(f"RISK SCORE: {r.score}    VERDICT: {r.verdict}")
    if r.verdict != "LOW RISK":
        print("MITRE ATT&CK: " + ", ".join(sorted({f['attack'] for f in r.findings})))
    print()


def main():
    ap = argparse.ArgumentParser(description="Check .eml files for signs of phishing.")
    ap.add_argument("files", nargs="+", help=".eml files to analyse")
    ap.add_argument("--json", metavar="FILE", help="also save the results as JSON")
    args = ap.parse_args()

    reports = []
    for path in args.files:
        try:
            r = analyse(path)
        except OSError as e:
            print(f"[!] Could not read {path}: {e}", file=sys.stderr)
            continue
        print_report(r)
        reports.append(r)

    if len(reports) > 1:
        print("SUMMARY")
        for r in reports:
            print(f"  {r.verdict:<16} score {r.score:>3}   {r.path}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump([{"file": r.path, "score": r.score, "verdict": r.verdict,
                        "info": r.info, "findings": r.findings} for r in reports], f, indent=2)
        print(f"\n[+] JSON report saved to {args.json}")


if __name__ == "__main__":
    main()
