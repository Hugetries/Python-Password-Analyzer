# Python Password Strength Analyzer

Command-line tool that rates a password and explains how to make it stronger.
Standard library only: no `pip install` needed (Python 3.8+).

## What it checks

| Check | How |
|---|---|
| Entropy | `H = L × log2(R)`, where R is the character pool (lower 26, upper 26, digits 10, symbols 33) |
| Common passwords | ~100 of the most-breached passwords, also catching variants such as `P@ssw0rd123!` (leetspeak + trailing digits/symbols) |
| Predictable patterns | Repeated characters (`aaa`), alphabet/keyboard runs (`abc`, `123`, `qwe`), years (`19xx`/`20xx`) |
| Crack time | Average brute-force time at 10 billion guesses/s (offline attack on a fast hash) |
| Breaches (optional) | [Have I Been Pwned](https://haveibeenpwned.com/Passwords) range API |

Entropy assumes every character is random, so it overrates human-chosen passwords.
Common passwords are always rated **Very Weak**, and patterned ones are capped at **Weak**.

## Usage

```bash
cd "Password analyzer"
python password_analyzer.py          # offline analysis
python password_analyzer.py --hibp   # also check known breaches
```

The password is read with `getpass`, so it is not shown on screen or saved in shell history.

Example: `Password123!` (the old version rated this **Strong**):

```
--- Security Report ---
Entropy: 78.84 bits
Strength: Very Weak (Common Password)
Est. offline crack time: instant (in every cracking wordlist)

Cryptographic Recommendations:
- This is a well-known password: choose something unique.
- Avoid predictable patterns: keyboard/alphabet sequence ('123').
- Implementation: Store this using Argon2id or BCrypt with a cost factor of 12+.
```

### Privacy of `--hibp`

It uses k-anonymity. The tool hashes the password with SHA-1 and sends only the **first 5 hex characters** to `api.pwnedpasswords.com`.
The API returns every hash suffix with that prefix, and the match is made locally.
Neither the password nor its full hash leaves your machine. Response padding is turned on, so response size reveals nothing either.

## Tests

```bash
cd "Password analyzer"
python -m unittest -v
```

The tests mock the network, so they run offline.

## Limitations

- The common-password list is small. For production, use a full list (e.g. SecLists `10-million-password-list-top-100000`) or [zxcvbn](https://github.com/dwolffram/zxcvbn-python).
- The crack-time estimate assumes a fast, unsalted hash. Argon2id or bcrypt make cracking many orders of magnitude slower.
