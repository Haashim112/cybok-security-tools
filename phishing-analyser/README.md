# Phishing Email Analyser

Reads saved emails (`.eml`) and scores them for phishing signs. Findings are mapped to
MITRE ATT&CK T1566 Phishing (.001 attachment, .002 link) and T1656 Impersonation.

| Area | What it checks |
|---|---|
| Headers | SPF, DKIM and DMARC results; Reply-To or Return-Path on a different domain; display names pretending to be a brand |
| Links | Link text that shows a different site to the real one; raw IPs; shorteners; punycode; lookalike domains (`paypa1`); plain http |
| Body | Urgency wording; requests for passwords, card or bank details; "Dear Customer" |
| Attachments | Risky types (.exe, .html, .iso, .docm...) and double extensions (`invoice.pdf.exe`) |

A score of 8 or more means **LIKELY PHISHING**, 4–7 means **SUSPICIOUS** and anything lower means **LOW RISK**.

## Run it

```bash
python3 make_samples.py                     # creates 6 harmless test emails in samples/
python3 phish_analyser.py samples/hmrc_refund.eml
python3 phish_analyser.py samples/*.eml --json report.json
```

Testing on a real email: in Apple Mail use **File > Save As > Raw Message Source**, or in Gmail use
**⋮ > Download message**. Don't put real emails with personal details on GitHub.

## Samples

| File | Type | Tricks used |
|---|---|---|
| hmrc_refund.eml | Phishing | SPF/DMARC fail, fake gov.uk link that goes to an IP, asks for bank details |
| paypal_limited.eml | Phishing | Lookalike domain `paypa1-security.com` that **passes** SPF and DKIM, bit.ly link |
| m365_password_expiry.eml | Phishing | Punycode lookalike of microsoft (Cyrillic "о"), HTML attachment |
| overdue_invoice.eml | Phishing | `Invoice.pdf.exe` double extension, Reply-To on another domain |
| github_legit.eml | Legitimate | All checks pass |
| training_legit.eml | Legitimate | Normal personal email |

## Tests

```bash
python3 -m unittest -v test_phish_analyser.py
```

## Limits

- Rule-based, so a well-written phishing email from a "clean" domain with no links could score low.
- Lookalike checks only catch one-character changes against a fixed list of brands.
- It cannot see where a link redirects to after the first hop.
