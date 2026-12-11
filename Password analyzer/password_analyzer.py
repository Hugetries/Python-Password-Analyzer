import argparse
import getpass
import hashlib
import math
import re
import urllib.request

# Top common passwords (subset of public breach lists). Matched case-insensitively,
# also after undoing leetspeak and stripping trailing digits/symbols ("P@ssw0rd123!" -> "password").
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111",
    "1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein",
    "696969", "shadow", "master", "666666", "qwertyuiop", "123321", "mustang", "1234567890",
    "michael", "654321", "superman", "1qaz2wsx", "7777777", "121212", "000000", "qazwsx",
    "123qwe", "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter",
    "buster", "soccer", "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou",
    "2000", "charlie", "robert", "thomas", "hockey", "ranger", "daniel", "starwars",
    "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcvbn", "555555", "11111111", "131313", "freedom", "777777", "pass", "maggie",
    "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer",
    "love", "ashley", "nicole", "chelsea", "biteme", "matthew", "access", "yankees",
    "987654321", "dallas", "austin", "thunder", "taylor", "matrix", "admin", "welcome",
    "login", "passw0rd", "administrator", "root", "changeme", "secret", "qwerty123",
}

LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm")
# Offline attack on a fast unsalted hash (e.g. MD5) with one modern GPU rig.
GUESSES_PER_SECOND = 1e10


class PasswordAnalyzer:
    def __init__(self, password):
        self.password = password
        self.pool_size = self._calculate_pool_size()

    def _calculate_pool_size(self):
        pool = 0
        if re.search(r'[a-z]', self.password): pool += 26
        if re.search(r'[A-Z]', self.password): pool += 26
        if re.search(r'[0-9]', self.password): pool += 10
        if re.search(r'[^a-zA-Z0-9]', self.password): pool += 33  # printable ASCII symbols incl. space
        return pool

    def calculate_entropy(self):
        if self.pool_size == 0:
            return 0
        # Formula: H = L * log2(R). Upper bound: assumes every character is random.
        entropy = len(self.password) * math.log2(self.pool_size)
        return round(entropy, 2)

    def is_common(self):
        lowered = self.password.lower()
        stripped = re.sub(r'[\d\W_]+$', '', lowered)
        candidates = {lowered, stripped, lowered.translate(LEET), stripped.translate(LEET)}
        return any(c in COMMON_PASSWORDS for c in candidates if c)

    def find_patterns(self):
        """Return human-readable descriptions of predictable patterns."""
        found = []
        lowered = self.password.lower()
        if re.search(r'(.)\1\1', self.password):
            found.append("repeated characters (e.g. 'aaa')")
        for seq in SEQUENCES:
            for i in range(len(seq) - 2):
                chunk = seq[i:i + 3]
                if chunk in lowered or chunk[::-1] in lowered:
                    found.append(f"keyboard/alphabet sequence ('{chunk}')")
                    break
        if re.search(r'(19|20)\d\d', self.password):
            found.append("looks like a year")
        return found

    def get_strength_label(self, entropy):
        if self.is_common():
            return "Very Weak (Common Password)"
        if entropy < 40: label = "Very Weak (Easily Crackable)"
        elif entropy < 60: label = "Weak (Subject to Brute Force)"
        elif entropy < 80: label = "Strong"
        else: label = "Very Strong (Secure)"
        # Entropy overestimates predictable passwords: cap them at "Weak".
        if self.find_patterns() and entropy >= 60:
            return "Weak (Predictable Pattern)"
        return label

    def crack_time(self, entropy):
        """Average brute-force time (half the keyspace) as a readable string."""
        if self.is_common():
            return "instant (in every cracking wordlist)"
        seconds = 2 ** entropy / 2 / GUESSES_PER_SECOND
        years = seconds / 31_557_600
        if years >= 1.38e10:
            return "longer than the age of the universe"
        if years >= 1e9:
            return f"~{years / 1e9:.3g} billion years"
        if years >= 1e6:
            return f"~{years / 1e6:.3g} million years"
        for unit, size in (("years", 31_557_600), ("days", 86_400), ("hours", 3_600), ("minutes", 60)):
            if seconds >= size:
                return f"~{seconds / size:,.0f} {unit}" if seconds / size >= 100 else f"~{seconds / size:.3g} {unit}"
        return "less than a minute"

    def crypto_recommendations(self):
        recs = []
        if len(self.password) < 12:
            recs.append("- Increase length to at least 12-16 characters.")
        if self.pool_size < 60:
            recs.append("- Mix uppercase, lowercase, numbers, and symbols.")
        if self.is_common():
            recs.append("- This is a well-known password: choose something unique.")
        for p in self.find_patterns():
            recs.append(f"- Avoid predictable patterns: {p}.")

        # Recommendation for storage
        recs.append("- Implementation: Store this using Argon2id or BCrypt with a cost factor of 12+.")
        return recs


# 0-4 meter level for each label, plus a plain-language verdict for non-experts.
LEVELS = {
    "Very Weak (Common Password)": (0, "Very weak: this is one of the most-used passwords"),
    "Very Weak (Easily Crackable)": (1, "Very weak: could be cracked almost instantly"),
    "Weak (Subject to Brute Force)": (2, "Weak: make it longer"),
    "Weak (Predictable Pattern)": (2, "Weak: long, but uses an easy-to-guess pattern"),
    "Strong": (3, "Strong: good enough for most accounts"),
    "Very Strong (Secure)": (4, "Very strong: great password"),
}


STORAGE_NOTE = "For developers: store passwords hashed with Argon2id or bcrypt (cost 12+), never in plain text."


def evaluate(password):
    """Everything a UI needs, in one place, so the CLI and GUI always agree."""
    a = PasswordAnalyzer(password)
    entropy = a.calculate_entropy()
    label = a.get_strength_label(entropy)
    level, verdict = LEVELS[label]
    return {
        "level": level,
        "label": label,
        "verdict": verdict,
        "entropy": entropy,
        "crack_time": a.crack_time(entropy),
        "checks": [
            ("At least 12 characters", len(password) >= 12),
            ("Upper and lower case letters", bool(re.search(r'[a-z]', password) and re.search(r'[A-Z]', password))),
            ("A number", bool(re.search(r'\d', password))),
            ("A symbol (e.g. ! # ?)", bool(re.search(r'[^a-zA-Z0-9]', password))),
            ("Not a common password", not a.is_common()),
            ("No predictable patterns", not a.find_patterns()),
        ],
        "tips": [r[2:] for r in a.crypto_recommendations() if not r.startswith("- Implementation")],
    }


def hibp_breach_count(password, timeout=10):
    """Times the password appears in Have I Been Pwned breaches.

    Uses k-anonymity: only the first 5 hex chars of the SHA-1 hash leave this machine.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "Python-Password-Analyzer", "Add-Padding": "true"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
    for line in body.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix == suffix:
            return int(count)
    return 0


def main():
    parser = argparse.ArgumentParser(description="Analyse password strength.")
    parser.add_argument("--hibp", action="store_true",
                        help="check Have I Been Pwned (sends only a 5-char hash prefix)")
    args = parser.parse_args()

    print("Password Strength Analyzer. Your typing stays hidden and nothing is saved.")
    while True:
        pwd = getpass.getpass("\nType a password (or press Enter to quit): ")
        if not pwd:
            break
        print_report(pwd, args.hibp)


def print_report(pwd, hibp=False):
    r = evaluate(pwd)
    # ASCII only, so it prints on any Windows console code page.
    bar = "#" * (r["level"] * 5 + 5) + "-" * ((4 - r["level"]) * 5)
    print(f"\n  [{bar}]  {r['verdict']}")
    bits = "" if r["level"] == 0 else f"   (entropy {r['entropy']} bits)"  # upper bound; misleading for common passwords
    print(f"  Time to crack: {r['crack_time']}{bits}\n")
    for text, ok in r["checks"]:
        print(f"  [{'x' if ok else ' '}] {text}")
    if hibp:
        try:
            count = hibp_breach_count(pwd)
            print(f"\n  Data breaches: {'FOUND ' + format(count, ',') + ' times. Do not use this password.' if count else 'not found'}")
        except OSError as e:
            print(f"\n  Data breaches: check failed ({e})")
    if r["tips"]:
        print("\n  How to improve:")
        for tip in r["tips"]:
            print(f"   - {tip}")
    print(f"\n  {STORAGE_NOTE}")


if __name__ == "__main__":
    main()
