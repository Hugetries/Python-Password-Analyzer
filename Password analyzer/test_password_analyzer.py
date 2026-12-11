import hashlib
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from password_analyzer import PasswordAnalyzer, evaluate, hibp_breach_count, print_report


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
        self.assertEqual(a.crack_time(a.calculate_entropy()), "longer than the age of the universe")
        a = PasswordAnalyzer("vT9#qL2!xR7@")
        self.assertRegex(a.crack_time(a.calculate_entropy()), r"^~[\d,]+ years$")  # no 1e+13 notation


class Evaluate(unittest.TestCase):
    def test_weak(self):
        r = evaluate("Password123!")
        self.assertEqual(r["level"], 0)
        self.assertIn("most-used", r["verdict"])
        failed = [text for text, ok in r["checks"] if not ok]
        self.assertEqual(failed, ["Not a common password", "No predictable patterns"])
        self.assertFalse(any("Argon2id" in t for t in r["tips"]))  # developer note kept out of user tips

    def test_strong_has_no_tips(self):
        r = evaluate("vT9#qL2!xR7@mW4$")
        self.assertEqual(r["level"], 4)
        self.assertTrue(all(ok for _, ok in r["checks"]))
        self.assertEqual(r["tips"], [])

    def test_every_label_has_a_level(self):
        for pwd in ("", "abc", "abcdefgh", "Zebra!abcdef9Kq", "kT9#qL2!", "vT9#qL2!xR7@mW4$", "password"):
            self.assertIn(evaluate(pwd)["level"], range(5))

    def test_cli_report(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            print_report("Password123!")
        out = buf.getvalue()
        self.assertIn("[#####--------------------]", out)
        self.assertNotIn("entropy", out)  # misleading next to a common password
        self.assertIn("[ ] Not a common password", out)
        out.encode("ascii")  # must print on any Windows code page


class Gui(unittest.TestCase):
    def test_live_update(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception as e:  # no display (e.g. CI)
            self.skipTest(f"no display: {e}")
        try:
            import password_gui
            root.withdraw()
            app = password_gui.App(root)
            self.assertEqual(app.verdict.cget("text"), "Start typing a password")
            self.assertEqual(str(app.breach_btn.state()), "('disabled',)")
            app.pwd.set("Password123!")
            self.assertIn("Very weak", app.verdict.cget("text"))
            self.assertNotIn("bits", app.detail.cget("text"))
            self.assertFalse(app.breach_btn.instate(["disabled"]))
            app.pwd.set("vT9#qL2!xR7@mW4$")
            self.assertIn("Very strong", app.verdict.cget("text"))
            self.assertTrue(all(l.cget("text").startswith("\u2714") for l in app.checks))
        finally:
            root.destroy()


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
