"""Tests for password_checker.py. Run with:  python3 -m unittest -v test_password_checker.py

The Have I Been Pwned lookup is tested with a fake response so the tests
work offline. Use the main script to test it live.
"""

import unittest
from unittest import mock

import password_checker as pc

BLOCK = pc.load_blocklist()


def verdict(pw, **kw):
    kw.setdefault("online", False)
    return pc.check_password(pw, BLOCK, **kw)[0]


class TestRules(unittest.TestCase):

    def test_common_password_rejected(self):
        self.assertEqual(verdict("password"), "REJECT")

    def test_leetspeak_variant_rejected(self):
        """P@ssw0rd123! is still 'password' underneath."""
        msgs = [m for _, m in pc.check_password("P@ssw0rd123!", BLOCK, online=False)[1]]
        self.assertTrue(any("small changes" in m for m in msgs))

    def test_short_password_rejected(self):
        self.assertEqual(verdict("Xk9#mQ2!vL"), "REJECT")  # 10 chars, random but too short

    def test_mfa_allows_8_characters(self):
        self.assertEqual(verdict("Xk9#mQ2!vL", mfa=True), "ACCEPT")

    def test_long_passphrase_accepted(self):
        self.assertEqual(verdict("violet-tractor-lantern-spoon-47"), "ACCEPT")

    def test_no_composition_rule(self):
        """An all-lowercase passphrase is fine under NIST, no symbol needed."""
        self.assertEqual(verdict("blue kettle under the bradford rain"), "ACCEPT")

    def test_username_in_password_rejected(self):
        self.assertEqual(verdict("raheemsecurepassphrase", username="raheem"), "REJECT")

    def test_repeats_flagged(self):
        self.assertEqual(verdict("aaaa1111bbbb2222"), "WEAK")

    def test_keyboard_walk_flagged(self):
        self.assertTrue(pc.has_sequence("myqwertpassphrase"))
        self.assertTrue(pc.has_sequence("zz9876zz"))
        self.assertFalse(pc.has_sequence("violet-tractor"))

    def test_unicode_counted_by_code_point(self):
        """NIST says each Unicode code point counts as one character."""
        findings = pc.check_password("ñandú-çafé-über-straße", BLOCK, online=False)[1]
        self.assertIn("Length 22", findings[0][1])


class TestHIBP(unittest.TestCase):

    def test_only_prefix_is_sent(self):
        """k-anonymity: the request URL holds only the first 5 hex chars of the SHA-1."""
        full = pc.sha1_hex("password")
        self.assertEqual(full, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")
        fake = mock.MagicMock()
        fake.__enter__.return_value.read.return_value = b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n"
        with mock.patch("urllib.request.urlopen", return_value=fake) as uo:
            count = pc.hibp_count("password")
        url = uo.call_args[0][0].full_url
        self.assertTrue(url.endswith("/range/5BAA6"))
        self.assertNotIn(full[5:], url)
        self.assertEqual(count, 52256179)

    def test_padding_rows_ignored(self):
        body = "AAAA0000000000000000000000000000000:0\r\nBBBB0000000000000000000000000000000:3"
        self.assertEqual(pc.parse_range_response(body, "CCCC0000000000000000000000000000000"), 0)
        self.assertEqual(pc.parse_range_response(body, "BBBB0000000000000000000000000000000"), 3)

    def test_breached_password_rejected(self):
        with mock.patch.object(pc, "hibp_count", return_value=123):
            self.assertEqual(verdict("correct horse battery staple", online=True), "REJECT")

    def test_no_connection_does_not_crash(self):
        with mock.patch.object(pc, "hibp_count", return_value=None):
            self.assertEqual(verdict("violet-tractor-lantern-spoon-47", online=True), "ACCEPT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
