# CyBOK Personal Development Projects

Three small Python security tools built for my CyBOK personal development plan.

| Folder | CyBOK Knowledge Area | What it does |
|---|---|---|
| `aes-file-encryptor` | Cryptography | Encrypts and decrypts files with AES-256-GCM, key derived from a password with scrypt; detects tampering and wrong passwords |
| `password-checker` | Authentication, Authorisation & Accountability | Checks passwords against NIST SP 800-63B-4 rules and the Have I Been Pwned breach database (k-anonymity) |
| `phishing-analyser` | Human Factors | Reads saved emails (.eml) and flags phishing signs in the headers, links, wording and attachments |

## Running on a Mac

1. Check Python 3 is installed: `python3 --version`.
   If it asks to install the command line developer tools, say yes, or install Python from python.org.
2. Open Terminal in this folder, then set up a virtual environment:

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. If you installed Python from python.org and the breach check says `CERTIFICATE_VERIFY_FAILED`,
   run **Applications > Python 3.x > Install Certificates.command** once.

Each folder has its own README with the commands to run and the tests.

## Tests

```bash
cd aes-file-encryptor && python3 -m unittest -v && cd ..
cd password-checker   && python3 -m unittest -v && cd ..
cd phishing-analyser  && python3 -m unittest -v && cd ..
```
