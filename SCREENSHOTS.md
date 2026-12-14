# Screenshots for Appendix A

Run these in Terminal on your Mac after the setup in README.md. Take one screenshot per figure
(Cmd + Shift + 4, then drag over the window).

| Figure | Where | What to run / show |
|---|---|---|
| 1A | aes-file-encryptor | `aes_tool.py` open in VS Code |
| 1B | aes-file-encryptor | `echo "Payroll run: 23 staff" > secret.txt` then `python3 aes_tool.py encrypt secret.txt`, `xxd secret.txt.enc \| head -4`, `python3 aes_tool.py decrypt secret.txt.enc`, `python3 aes_tool.py hash secret.txt decrypted_secret.txt` |
| 1C | aes-file-encryptor | `python3 aes_tool.py decrypt secret.txt.enc` with a wrong password, `python3 aes_tool.py tamper secret.txt.enc`, `python3 aes_tool.py decrypt tampered_secret.txt.enc` with the right password, then `python3 -m unittest -v` |
| 2A | password-checker | `password_checker.py` open in VS Code |
| 2B | password-checker | `python3 password_checker.py --audit test_passwords.txt --show --username leeds` (scroll so the breach results and AUDIT SUMMARY are visible; may need two screenshots) |
| 2C | password-checker | `python3 -m unittest -v` |
| 3A | phishing-analyser | `phish_analyser.py` open in VS Code |
| 3B | phishing-analyser | `python3 phish_analyser.py samples/paypal_limited.eml` |
| 3C | phishing-analyser | `python3 phish_analyser.py samples/*.eml` (the SUMMARY at the bottom), then `python3 -m unittest -v` |
| 4A | GitHub | The repository page and its commit history |

## Putting it on GitHub

```bash
cd cybok-projects
git init
git add .
git commit -m "Add AES encryptor, password checker and phishing analyser"
git branch -M main
git remote add origin https://github.com/Ra1402/cybok-security-tools.git   # create the empty repo on GitHub first
git push -u origin main
```

It looks better if you commit each project separately (e.g. one commit per folder) so the history shows the work.
