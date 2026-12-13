# Password strength auditor

I built this command-line tool to learn how passwords actually get broken, and how to check one safely. It tests a password against local pattern rules, looks it up in the Have I Been Pwned breach data without sending the password, and gives a verdict with reasons and fixes.

## What it checks

On your machine:

- Length, which matters most
- Common passwords, including ones with extras added, such as `password123!`
- Substitutions such as `p@ssw0rd`
- Keyboard runs on QWERTY, AZERTY and QWERTZ
- Sequences, repeats, years and digit-only passwords

Online: whether the password appears in known breaches.

I followed NIST SP 800-63B and didn't require uppercase letters or symbols. Those rules push people toward predictable passwords like `Password1!`. A breached password always fails.

## Running it

You need Python 3.8 or newer.

```
pip install -r requirements.txt
python auditor.py
```

`--offline` skips the breach lookup and marks the result unverified. Exit codes are `0` for GOOD or STRONG, `1` for anything else and `2` for a usage error.

The password is typed at a hidden prompt. I don't accept it as an argument, because it would show up in the process list and shell history. On Windows you can't pipe it in, so run the tool interactively.

## How the breach check protects the password

1. The password is hashed with SHA-1 on your machine.
2. Only the first 5 characters of the hash are sent.
3. The server returns all the hash endings that share that start.
4. The tool compares the other 35 characters locally.

The server never gets the password or the full hash, and can't tell which entry you were looking for. The `Add-Padding` header adds fake entries so the response size reveals less. SHA-1 is weak for other uses, but here it's only a lookup index required by the API.

If the lookup fails, the tool says so. It never calls an unchecked password safe or gives it the top rating.

## Limitations

- It doesn't know if you reuse the password elsewhere.
- The bundled list has only about 200 passwords, so offline checks are weak.
- There's no dictionary, so a single word like `hippopotamus` passes the local checks.
- The score explains a verdict. It isn't an entropy or crack-time calculation.
- A strong password is no replacement for multi-factor authentication.

## Tests

```
python -m pytest
```

The tests use made-up passwords and a mocked API, with no network access.

## Project layout

```
auditor.py    entry point
rules.py      offline checks
breach.py     breach lookup
report.py     scoring and output; never receives the password
data/         common password list
tests/        test suite
```

## What I learned

(to fill in)

## Credits

This is my project, built with help from Claude Code, which helped write the code, including the breach lookup.

Breach data and API: [Have I Been Pwned](https://haveibeenpwned.com).