import hashlib
import unittest
from unittest import mock

from password_analyzer import PasswordAnalyzer, hibp_breach_count


def label(pwd):
    a = PasswordAnalyzer(pwd)
    return a.get_strength_label(a.calculate_entropy())


class PoolAndEntropy(unittest.TestCase):
    def test_digits_add_ten(self):
        self.assertEqual(PasswordAnalyzer("1234").pool_size, 10)

    def test_full_pool(self):
        self.assertEqual(PasswordAnalyzer("aA1!").pool_size, 26 + 26 + 10 + 33)

    def test_empty(self):
        self.assertEqual(PasswordAnalyzer("").calculate_entropy(), 0)


class Weakness(unittest.TestCase):
    def test_common_variants(self):
        for pwd in ("password", "Password123!", "P@ssw0rd", "qwerty123", "Sunshine2024"):
            self.assertTrue(PasswordAnalyzer(pwd).is_common(), pwd)
            self.assertEqual(label(pwd), "Very Weak (Common Password)", pwd)

    def test_patterns_cap_strength(self):
        self.assertEqual(label("Zebra!abcdef9Kq"), "Weak (Predictable Pattern)")

    def test_random_is_strong(self):
        self.assertEqual(label("vT9#qL2!xR7@mW4$"), "Very Strong (Secure)")
        self.assertEqual(PasswordAnalyzer("vT9#qL2!xR7@mW4$").find_patterns(), [])

    def test_crack_time(self):
        a = PasswordAnalyzer("password")
        self.assertIn("instant", a.crack_time(a.calculate_entropy()))
        a = PasswordAnalyzer("vT9#qL2!xR7@mW4$")
        self.assertIn("years", a.crack_time(a.calculate_entropy()))


class Hibp(unittest.TestCase):
    def _fake(self, body):
        resp = mock.MagicMock()
        resp.__enter__.return_value.read.return_value = body.encode()
        return resp

    def test_only_prefix_sent_and_count_parsed(self):
        digest = hashlib.sha1(b"hunter2").hexdigest().upper()
        body = f"0000000000000000000000000000000000A:0\r\n{digest[5:]}:42\r\n"
        with mock.patch("urllib.request.urlopen", return_value=self._fake(body)) as m:
            self.assertEqual(hibp_breach_count("hunter2"), 42)
        url = m.call_args[0][0].full_url
        self.assertTrue(url.endswith("/range/" + digest[:5]))
        self.assertNotIn(digest[5:], url)

    def test_not_found(self):
        with mock.patch("urllib.request.urlopen", return_value=self._fake("ABC:1\r\n")):
            self.assertEqual(hibp_breach_count("vT9#qL2!xR7@mW4$"), 0)


if __name__ == "__main__":
    unittest.main()
