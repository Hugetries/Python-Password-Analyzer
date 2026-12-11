# Python Password Strength Analyzer

Rates a password as you type and tells you, in plain words, how to make it stronger.
Use it as a desktop window or in the terminal.
Standard library only: no `pip install` needed (Python 3.8+).

![Password Strength Checker window](docs/screenshot.png)

## Quick start

```bash
cd "Password analyzer"
python password_gui.py               # desktop window (recommended)
python password_analyzer.py          # terminal version
python password_analyzer.py --hibp   # terminal + data-breach check
```

**Window features**
- A 5-step colour meter and a plain-language verdict that update on every keystroke
- A checklist (length, upper/lower case, number, symbol, not common, no patterns) with ✔/✘, so colour is never the only signal
- "How to improve" tips that only appear when there is something to fix
- A **Show** toggle to check what you typed
- A **Check data breaches** button (or press Enter) that runs in the background, so the window never freezes
- Esc clears the box. Nothing is saved.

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

## Terminal version

The password is read with `getpass`, so it is not shown on screen or saved in shell history.
After each report the tool asks for another password. Press Enter on an empty line to quit.

Example: `Password123!` (the original version rated this **Strong**):

```
  [#####--------------------]  Very weak: this is one of the most-used passwords
  Time to crack: instant (in every cracking wordlist)

  [x] At least 12 characters
  [x] Upper and lower case letters
  [x] A number
  [x] A symbol (e.g. ! # ?)
  [ ] Not a common password
  [ ] No predictable patterns

  How to improve:
   - This is a well-known password: choose something unique.
   - Avoid predictable patterns: keyboard/alphabet sequence ('123').

  For developers: store passwords hashed with Argon2id or bcrypt (cost 12+), never in plain text.
```

Entropy is hidden for common passwords. Next to "very weak", a high bit count only confuses.

### Privacy of the breach check

It uses k-anonymity. The tool hashes the password with SHA-1 and sends only the **first 5 hex characters** to `api.pwnedpasswords.com`.
The API returns every hash suffix with that prefix, and the match is made locally.
Neither the password nor its full hash leaves your machine. Response padding is turned on, so response size reveals nothing either.

## Tests

```bash
cd "Password analyzer"
python -m unittest -v
```

The tests mock the network, so they run offline. The GUI test is skipped on machines without a display.

## Limitations

- The common-password list is small. For production, use a full list (e.g. SecLists `10-million-password-list-top-100000`) or [zxcvbn](https://github.com/dwolffram/zxcvbn-python).
- The crack-time estimate assumes a fast, unsalted hash. Argon2id or bcrypt make cracking many orders of magnitude slower.
