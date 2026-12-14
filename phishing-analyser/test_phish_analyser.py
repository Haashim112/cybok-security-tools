"""Tests for phish_analyser.py. Run with:  python3 -m unittest -v test_phish_analyser.py
(run make_samples.py first if the samples folder is empty)"""

import os
import unittest

import phish_analyser as pa

S = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")


def report(name):
    return pa.analyse(os.path.join(S, name))


class TestSamples(unittest.TestCase):

    def test_phishing_samples_detected(self):
        for name in ("hmrc_refund.eml", "paypal_limited.eml",
                     "m365_password_expiry.eml", "overdue_invoice.eml"):
            with self.subTest(name=name):
                self.assertEqual(report(name).verdict, "LIKELY PHISHING")

    def test_legit_samples_not_flagged(self):
        for name in ("github_legit.eml", "training_legit.eml"):
            with self.subTest(name=name):
                r = report(name)
                self.assertEqual(r.verdict, "LOW RISK")
                self.assertEqual(r.findings, [])

    def test_spf_pass_is_not_enough(self):
        """The PayPal lookalike passes SPF and DKIM but is still caught."""
        r = report("paypal_limited.eml")
        self.assertEqual(r.info["spf"], "pass")
        self.assertEqual(r.verdict, "LIKELY PHISHING")

    def test_mismatched_link_found(self):
        msgs = " ".join(f["message"] for f in report("hmrc_refund.eml").findings)
        self.assertIn("really goes to '185.220.101.47'", msgs)

    def test_double_extension_found(self):
        msgs = " ".join(f["message"] for f in report("overdue_invoice.eml").findings)
        self.assertIn("Double extension", msgs)


class TestHelpers(unittest.TestCase):

    def test_registered_domain(self):
        self.assertEqual(pa.registered_domain("login.example.co.uk"), "example.co.uk")
        self.assertEqual(pa.registered_domain("a.b.github.com"), "github.com")

    def test_lookalikes(self):
        self.assertEqual(pa.brand_lookalike("paypa1.com"), "paypal")
        self.assertEqual(pa.brand_lookalike("secure-paypal.verify-now.net"), "paypal")
        self.assertEqual(pa.brand_lookalike("hrnrc.co.uk"), None)  # distance 2, not caught (known limit)
        self.assertIsNone(pa.brand_lookalike("www.paypal.com"))
        self.assertIsNone(pa.brand_lookalike("github.com"))

    def test_ip_detection(self):
        self.assertTrue(pa.is_ip("185.220.101.47"))
        self.assertFalse(pa.is_ip("gov.uk"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
