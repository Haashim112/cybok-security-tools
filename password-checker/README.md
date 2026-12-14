# Password Strength and Breach Checker

Checks passwords against the rules in **NIST SP 800-63B-4** (2025) and the **Have I Been Pwned**
Pwned Passwords database.

| Check | Rule |
|---|---|
| Length | 15+ characters if the password is the only factor, 8+ with MFA (`--mfa`) |
| Blocklist | Not one of the 10,000 most common passwords, including simple changes like `P@ssw0rd123!` |
| Context | Doesn't contain the username or service name (`--username`, `--service`) |
| Patterns | Warns about repeats (`aaaa`) and sequences or keyboard walks (`1234`, `qwer`) |
| Composition | Only reported, not enforced, because NIST says not to force symbols or numbers |
| Breaches | Checked with Have I Been Pwned using k-anonymity: only the first 5 characters of the SHA-1 hash are sent |

## Run it

```bash
python3 password_checker.py                         # type a password (hidden)
python3 password_checker.py --username raheem       # also checks for your username
python3 password_checker.py --audit test_passwords.txt --show   # audit the test list
python3 password_checker.py --audit test_passwords.txt --show --offline   # without breach lookup
```

`test_passwords.txt` contains made-up test passwords only. Never put real passwords in a file.

## Tests

```bash
python3 -m unittest -v test_password_checker.py
```

14 tests. The breach lookup is tested with a fake response, so the tests also show that only the
5-character hash prefix goes into the request URL.

## Credits

`data/10k-most-common.txt` comes from SecLists by Daniel Miessler (MIT licence):
https://github.com/danielmiessler/SecLists
