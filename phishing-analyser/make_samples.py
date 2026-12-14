#!/usr/bin/env python3
"""
Creates the harmless test emails in samples/. All of them are fake and were
written for testing; the phishing ones copy tricks seen in real UK phishing
campaigns (fake HMRC refunds, PayPal lookalikes, Microsoft 365 password expiry).
No real malware is included: the "attachments" are short text placeholders.
"""

import os
from email.message import EmailMessage

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
os.makedirs(OUT, exist_ok=True)


def save(name, msg):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(bytes(msg))
    print("wrote samples/" + name)


def base(frm, to, subject, auth, received, date, return_path=None, reply_to=None):
    m = EmailMessage()
    if return_path:
        m["Return-Path"] = return_path
    for r in received:
        m["Received"] = r
    m["Authentication-Results"] = auth
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subject
    m["Date"] = date
    if reply_to:
        m["Reply-To"] = reply_to
    return m


# 1. Fake HMRC tax refund --------------------------------------------------
m = base(
    frm='"HMRC Tax Refunds" <refunds@hmrc-gov-refund.com>',
    to="raheem.test@example.com",
    subject="Tax Refund Notification - Action Required",
    auth="mx.example.com; spf=fail smtp.mailfrom=cheap-bulk-mailer.net; dkim=none; dmarc=fail header.from=hmrc-gov-refund.com",
    received=["from mailer01.cheap-bulk-mailer.net (185.220.101.47) by mx.example.com; Mon, 14 Dec 2026 08:12:03 +0000"],
    date="Mon, 14 Dec 2026 08:12:01 +0000",
    return_path="<bounce-7731@cheap-bulk-mailer.net>",
    reply_to="hmrc.claims@mail-securebox.com",
)
m.set_content("Dear Customer,\n\nYou are due a tax refund of £612.40. Claim your refund within 24 hours "
              "or it will be cancelled.\n\nhttps://www.gov.uk/claim-tax-refund\n\nHM Revenue & Customs")
m.add_alternative("""<html><body>
<p>Dear Customer,</p>
<p>After the last annual calculation of your fiscal activity we have determined that you are eligible
to receive a tax refund of <b>&pound;612.40</b>.</p>
<p>Claim your refund <b>within 24 hours</b> or it will be cancelled. You will need to confirm your bank
details, including your sort code and card number, so the refund can be paid.</p>
<p><a href="http://185.220.101.47/hmrc/refund.php?id=88213">https://www.gov.uk/claim-tax-refund</a></p>
<p>HM Revenue &amp; Customs</p>
</body></html>""", subtype="html")
save("hmrc_refund.eml", m)

# 2. PayPal lookalike (passes SPF and DKIM because the attacker owns the domain)
m = base(
    frm='"PayPal" <service@paypa1-security.com>',
    to="raheem.test@example.com",
    subject="Your account has been limited",
    auth="mx.example.com; spf=pass smtp.mailfrom=paypa1-security.com; dkim=pass header.d=paypa1-security.com; dmarc=none",
    received=["from mail.paypa1-security.com (45.153.160.2) by mx.example.com; Sun, 13 Dec 2026 21:40:44 +0000"],
    date="Sun, 13 Dec 2026 21:40:42 +0000",
    return_path="<service@paypa1-security.com>",
)
m.set_content("We noticed unusual activity on your account. Your account has been limited.")
m.add_alternative("""<html><body>
<p>Hello,</p>
<p>We noticed <b>unusual activity</b> on your PayPal account. Your account has been suspended
until you verify your identity.</p>
<p>Please confirm your card details and security code here:
<a href="https://bit.ly/3pPaYpL-verify">Restore my account</a></p>
<p>Final notice: failure to do this will result in permanent closure.</p>
<p>PayPal</p>
</body></html>""", subtype="html")
save("paypal_limited.eml", m)

# 3. Microsoft 365 password expiry with an HTML attachment and punycode link
fake_host = "login." + "micrоsoft-365".encode("idna").decode() + ".com"   # Cyrillic о
m = base(
    frm='"Microsoft 365 Admin" <no-reply@office365-alerts.net>',
    to="raheem.test@example.com",
    subject="Password expires today - keep current password",
    auth="mx.example.com; spf=softfail smtp.mailfrom=office365-alerts.net; dkim=fail; dmarc=fail",
    received=["from vps-22871.hostingco.example (91.92.240.15) by mx.example.com; Fri, 11 Dec 2026 06:03:10 +0000"],
    date="Fri, 11 Dec 2026 06:03:08 +0000",
)
m.set_content("Your password expires today. Keep your current password: https://" + fake_host + "/keep")
m.add_alternative(f"""<html><body>
<p>Dear user,</p>
<p>The password for your Microsoft 365 account <b>expires today</b>. Action required.</p>
<p><a href="https://{fake_host}/keep">Keep current password</a></p>
<p>Or open the attached form to keep your password.</p>
</body></html>""", subtype="html")
m.add_attachment(b"<!-- harmless placeholder for a credential-harvesting HTML form -->",
                 maintype="text", subtype="html", filename="Password_Keep_Form.html")
save("m365_password_expiry.eml", m)

# 4. Fake invoice with a double extension inside a zip ---------------------
m = base(
    frm='"Accounts Department" <accounts@northern-supplies-ltd.co.uk>',
    to="raheem.test@example.com",
    subject="Overdue invoice INV-20931",
    auth="mx.example.com; spf=none; dkim=none; dmarc=none",
    received=["from [102.89.44.12] by mx.example.com; Thu, 10 Dec 2026 15:22:51 +0000"],
    date="Thu, 10 Dec 2026 15:22:50 +0000",
    reply_to="payments.nsl@outlook-mailbox.org",
)
m.set_content("Hi,\n\nPlease see the attached overdue invoice. Payment is needed immediately.\n\nRegards\nAccounts")
m.add_attachment(b"harmless placeholder", maintype="application", subtype="octet-stream",
                 filename="Invoice_INV-20931.pdf.exe")
save("overdue_invoice.eml", m)

# 5. Real-looking legitimate GitHub notification ---------------------------
m = base(
    frm='"GitHub" <noreply@github.com>',
    to="raheem.test@example.com",
    subject="[GitHub] A new SSH key was added to your account",
    auth="mx.example.com; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com",
    received=["from out-21.smtp.github.com (192.30.252.204) by mx.example.com; Sat, 12 Dec 2026 18:01:12 +0000"],
    date="Sat, 12 Dec 2026 18:01:11 +0000",
    return_path="<noreply@github.com>",
)
m.set_content("Hey Ra1402,\n\nThe following SSH key was added to your account: MacBook Air\n\n"
              "If you believe this key was added in error, you can remove it at "
              "https://github.com/settings/keys\n\nThanks,\nThe GitHub Team")
save("github_legit.eml", m)

# 6. Normal personal email -------------------------------------------------
m = base(
    frm='"Coach Dan" <dan.coach.test@gmail.com>',
    to="raheem.test@example.com",
    subject="Saturday training moved to 10am",
    auth="mx.example.com; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com",
    received=["from mail-sor-f41.google.com (209.85.220.41) by mx.example.com; Wed, 9 Dec 2026 19:44:30 +0000"],
    date="Wed, 9 Dec 2026 19:44:29 +0000",
    return_path="<dan.coach.test@gmail.com>",
)
m.set_content("Hi Raheem,\n\nJust letting you know Saturday's under-12s session is moving to 10am because "
              "the pitch is booked earlier. Same place as usual.\n\nCheers,\nDan")
save("training_legit.eml", m)
