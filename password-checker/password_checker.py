#!/usr/bin/env python3
"""
Password Strength and Breach Checker
------------------------------------
Checks passwords against the password rules in NIST SP 800-63B-4 (2025):

  * at least 15 characters if the password is the only login factor
    (at least 8 if it is used with MFA)
  * should allow at least 64 characters
  * NO composition rules (no "must have a symbol"), length matters more
  * must be checked against a blocklist of common / breached passwords
  * must not contain context words such as the username or service name

It also checks the password against the Have I Been Pwned "Pwned Passwords"
database using k-anonymity: only the first 5 characters of the SHA-1 hash are
sent, so the password (and its full hash) never leaves your machine.

Usage:
    python3 password_checker.py                      # prompts, input hidden
    python3 password_checker.py --username raheem --service bankapp
    python3 password_checker.py --mfa                # use the 8-char MFA minimum
    python3 password_checker.py --audit test_passwords.txt   # check a list
    python3 password_checker.py --offline            # skip the HIBP lookup
"""

import argparse
import getpass
import hashlib
import os
import re
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BLOCKLIST_PATH = os.path.join(HERE, "data", "10k-most-common.txt")
HIBP_URL = "https://api.pwnedpasswords.com/range/"

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                      "7": "t", "@": "a", "$": "s", "!": "i"})


# ---------------------------------------------------------------- blocklist
def load_blocklist(path=BLOCKLIST_PATH):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        print(f"[!] Blocklist not found at {path}, blocklist check skipped.")
        return set()


# --------------------------------------------------------------- HIBP check
def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def parse_range_response(body: str, suffix: str) -> int:
    """Find our hash suffix in the HIBP range response and return its count."""
    for line in body.splitlines():
        if ":" not in line:
            continue
        h, count = line.strip().split(":", 1)
        if h == suffix:
            return int(count)  # padding rows have count 0, so they never match a real hit
    return 0


def hibp_count(password: str, timeout=10):
    """Return how many times the password appears in known breaches, or None on error."""
    digest = sha1_hex(password)
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        HIBP_URL + prefix,
        headers={"User-Agent": "raheem-password-checker", "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError) as e:
        print(f"[!] Could not reach Have I Been Pwned: {e}")
        return None
    return parse_range_response(body, suffix)


# ----------------------------------------------------------- pattern checks
def has_repeats(pw: str) -> bool:
    """Same character 4+ times in a row, e.g. 'aaaa' or '1111'."""
    return re.search(r"(.)\1{3,}", pw) is not None


def has_sequence(pw: str, length=4) -> bool:
    """Runs like 'abcd', '1234', 'dcba' or keyboard walks like 'qwer'."""
    low = pw.lower()
    for i in range(len(low) - length + 1):
        chunk = low[i:i + length]
        codes = [ord(c) for c in chunk]
        diffs = {codes[j + 1] - codes[j] for j in range(length - 1)}
        if diffs in ({1}, {-1}) and chunk.isalnum():
            return True
        for row in KEYBOARD_ROWS:
            if chunk in row or chunk in row[::-1]:
                return True
    return False


def base_word(pw: str) -> str:
    """Strip trailing digits/symbols and undo simple leetspeak: 'P@ssw0rd123!' -> 'password'."""
    # take the trailing/leading digits and symbols off first, then undo leetspeak
    stripped = re.sub(r"[\d\W_]+$", "", pw)
    stripped = re.sub(r"^[\d\W_]+", "", stripped)
    return stripped.translate(LEET).lower()


def char_classes(pw: str) -> int:
    return sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])


# --------------------------------------------------------------- main check
def check_password(pw, blocklist, username=None, service=None, mfa=False, online=True):
    """Return (verdict, list of (status, message), breach_count)."""
    findings = []
    min_len = 8 if mfa else 15
    length = len(pw)  # Python counts Unicode code points, as NIST asks

    # 1. length
    if length < 8:
        findings.append(("FAIL", f"Length {length}: below the absolute NIST minimum of 8"))
    elif length < min_len:
        findings.append(("FAIL", f"Length {length}: below {min_len}, the NIST minimum when a password is the only factor"))
    else:
        findings.append(("PASS", f"Length {length}: meets the NIST minimum of {min_len}"))
    if length > 64:
        findings.append(("INFO", "Over 64 characters: some systems may cut this off"))

    # 2. blocklist (exact match and simple variations)
    low = pw.lower()
    base = base_word(pw)
    if low in blocklist:
        findings.append(("FAIL", "On the list of 10,000 most common passwords"))
    elif base and len(base) >= 4 and base in blocklist:
        findings.append(("FAIL", f"Common password with small changes (based on '{base}')"))
    else:
        findings.append(("PASS", "Not on the common password blocklist"))

    # 3. context words
    for label, word in (("username", username), ("service name", service)):
        if word and len(word) >= 3 and word.lower() in low:
            findings.append(("FAIL", f"Contains the {label} '{word}'"))

    # 4. patterns
    if has_repeats(pw):
        findings.append(("WARN", "Contains a character repeated 4+ times in a row"))
    if has_sequence(pw):
        findings.append(("WARN", "Contains a sequence or keyboard pattern (e.g. 1234, abcd, qwer)"))

    # 5. composition: reported for info only, NIST says not to enforce it
    findings.append(("INFO", f"Uses {char_classes(pw)} of 4 character types "
                             "(NIST says not to force this, length matters more)"))

    # 6. breach check
    count = None
    if online:
        count = hibp_count(pw)
        if count is None:
            findings.append(("INFO", "Breach check skipped (no connection)"))
        elif count > 0:
            findings.append(("FAIL", f"Found {count:,} times in known data breaches (Have I Been Pwned)"))
        else:
            findings.append(("PASS", "Not found in known data breaches (Have I Been Pwned)"))

    statuses = [s for s, _ in findings]
    if "FAIL" in statuses:
        verdict = "REJECT"
    elif "WARN" in statuses:
        verdict = "WEAK"
    else:
        verdict = "ACCEPT"
    return verdict, findings, count


def mask(pw: str) -> str:
    if len(pw) <= 2:
        return "*" * len(pw)
    return pw[0] + "*" * (len(pw) - 2) + pw[-1]


def print_report(pw, verdict, findings, show=False):
    label = pw if show else mask(pw)
    print(f"\nPassword: {label}")
    for status, msg in findings:
        print(f"  [{status:<4}] {msg}")
    print(f"  VERDICT: {verdict}")


def main():
    ap = argparse.ArgumentParser(description="Check passwords against NIST SP 800-63B-4 and Have I Been Pwned.")
    ap.add_argument("--username")
    ap.add_argument("--service")
    ap.add_argument("--mfa", action="store_true", help="password is used with MFA (8-char minimum)")
    ap.add_argument("--offline", action="store_true", help="skip the Have I Been Pwned lookup")
    ap.add_argument("--audit", metavar="FILE", help="check every password in a file (one per line)")
    ap.add_argument("--show", action="store_true", help="show passwords in the audit output (test lists only)")
    args = ap.parse_args()

    blocklist = load_blocklist()
    print(f"[+] Loaded {len(blocklist):,} common passwords into the blocklist")

    if args.audit:
        with open(args.audit, encoding="utf-8") as f:
            passwords = [line.rstrip("\n") for line in f if line.strip()]
        totals = {"ACCEPT": 0, "WEAK": 0, "REJECT": 0}
        breached = 0
        for pw in passwords:
            verdict, findings, count = check_password(
                pw, blocklist, args.username, args.service, args.mfa, not args.offline)
            totals[verdict] += 1
            if count:
                breached += 1
            print_report(pw, verdict, findings, args.show)
        print("\n================ AUDIT SUMMARY ================")
        print(f"  Passwords checked : {len(passwords)}")
        for k, v in totals.items():
            print(f"  {k:<17} : {v}")
        if not args.offline:
            print(f"  Found in breaches : {breached}")
        return

    pw = getpass.getpass("Enter password to check (hidden): ")
    if not pw:
        sys.exit("[!] No password entered.")
    verdict, findings, _ = check_password(
        pw, blocklist, args.username, args.service, args.mfa, not args.offline)
    print_report(pw, verdict, findings)


if __name__ == "__main__":
    main()
