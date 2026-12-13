"""Local pattern checks.

Everything here runs offline on the password string. No network calls, no
writing anything anywhere: see breach.py for the one thing that leaves the
machine, and even that is only a hash prefix.

Each check returns Findings that describe a problem. Deciding how bad a
Finding is, and what rating comes out of a pile of them, is report.py's job --
these functions only observe.
"""

import os
import re
from datetime import date
from itertools import product
from typing import Dict, List, NamedTuple, Set


class Finding(NamedTuple):
    code: str       # stable id, so tests assert on this and not on wording
    severity: str   # "fatal" | "high" | "medium" | "low"
    detail: str     # what is wrong, in plain words
    fix: str        # what to do about it


DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
COMMON_PASSWORDS_FILE = os.path.join(DATA_DIR, "common_passwords.txt")

# NIST SP 800-63B 5.1.1.2: 8 characters is the floor for a user-chosen secret,
# and length is the control that actually matters. These two numbers are the
# only "score" thresholds in the project.
MIN_LENGTH = 8
GOOD_LENGTH = 12
STRONG_LENGTH = 16

# Letter rows only. The digit row is a run of digits, so check_sequences
# already covers it, and reporting "1234" twice under two names helps nobody.
KEYBOARD_ROWS = (
    "qwertyuiop", "asdfghjkl", "zxcvbnm",      # QWERTY
    "azertyuiop", "qsdfghjklm", "wxcvbn",      # AZERTY
    "qwertzuiop",                               # QWERTZ
)

ALPHABET = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"

# One leet character can stand for more than one letter: "l1ght" wants 1 -> i,
# "he11o" wants 1 -> l. So each key maps to every plausible letter and we test
# the combinations, rather than guessing one and missing half the cases.
LEET_MAP: Dict[str, str] = {
    "4": "a", "@": "a", "8": "b", "(": "c", "3": "e",
    "6": "g", "9": "g", "1": "il", "!": "i", "|": "il",
    "0": "o", "5": "s", "$": "s", "7": "t", "+": "t", "2": "z",
}

# A password with many leet characters would explode into thousands of
# variants. Past this many we stop generating: the check is a heuristic, not a
# promise, and a 30-second startup would be a worse bug than a missed match.
MAX_LEET_VARIANTS = 64

_common_cache = None


def load_common_passwords(path: str = COMMON_PASSWORDS_FILE) -> Set[str]:
    """Read the bundled list once and keep it in memory."""
    global _common_cache
    if _common_cache is None:
        with open(path, "r", encoding="utf-8") as handle:
            _common_cache = {
                line.strip().lower()
                for line in handle
                if line.strip() and not line.startswith("#")
            }
    return _common_cache


def leet_variants(password: str) -> Set[str]:
    """Every plain-letter reading of a leet-spelled password.

    "p@ssw0rd" -> {"password"}.  Returns the lowercased original too, so a
    caller can test one set against the common list.
    """
    lowered = password.lower()
    choices = [LEET_MAP.get(char, char) for char in lowered]

    total = 1
    for choice in choices:
        total *= len(choice)
        if total > MAX_LEET_VARIANTS:
            return {lowered}

    return {"".join(combination) for combination in product(*choices)}


def _strip_affixes(word: str) -> str:
    """Drop digits and punctuation from both ends.

    "password123!" -> "password".  Appending a year or a "!" to a common word
    is the single most common way people try to satisfy a composition rule,
    and it buys almost nothing against a cracker that tries exactly that.
    """
    return re.sub(r"^[\W\d_]+|[\W\d_]+$", "", word, flags=re.UNICODE)


def check_length(password: str) -> List[Finding]:
    length = len(password)
    if length < MIN_LENGTH:
        return [Finding(
            "too_short", "fatal",
            "Only {} characters. Below the 8-character minimum.".format(length),
            "Use a passphrase of 4 or more unrelated words.",
        )]
    if length < GOOD_LENGTH:
        return [Finding(
            "short", "high",
            "{} characters. Long enough to be allowed, short enough to be "
            "brute-forced offline.".format(length),
            "Aim for {} characters or more.".format(GOOD_LENGTH),
        )]
    if length < STRONG_LENGTH:
        return [Finding(
            "moderate_length", "low",
            "{} characters. Reasonable, not generous.".format(length),
            "Adding words is the cheapest strength you can buy.",
        )]
    return []


def check_common(password: str) -> List[Finding]:
    common = load_common_passwords()
    lowered = password.lower()

    if lowered in common:
        return [Finding(
            "common_password", "fatal",
            "This is one of the most-guessed passwords in existence.",
            "Pick something that was never on a list. Use a password manager.",
        )]

    base = _strip_affixes(lowered)
    if base and base != lowered and base in common:
        return [Finding(
            "common_with_affix", "fatal",
            'Built from the common password "{}" with characters added at the '
            "edges.".format(base),
            "Crackers apply those additions automatically. Change the word, "
            "not the decoration.",
        )]
    return []


def check_substitutions(password: str) -> List[Finding]:
    common = load_common_passwords()
    lowered = password.lower()

    for variant in leet_variants(password):
        if variant == lowered:
            continue  # not a substitution, just the password itself
        for candidate in (variant, _strip_affixes(variant)):
            if candidate and candidate in common:
                return [Finding(
                    "leet_substitution", "fatal",
                    'A character-swapped spelling of the common password '
                    '"{}".'.format(candidate),
                    "Every cracking tool undoes these swaps as a first step. "
                    "They add no real work.",
                )]
    return []


def check_keyboard_walk(password: str) -> List[Finding]:
    lowered = password.lower()
    for row in KEYBOARD_ROWS:
        for line in (row, row[::-1]):
            for start in range(len(lowered) - 3):
                for end in range(len(lowered), start + 3, -1):
                    run = lowered[start:end]
                    if run in line:
                        return [Finding(
                            "keyboard_walk", "high",
                            'Contains "{}", a straight run across the '
                            "keyboard.".format(run),
                            "Keyboard paths are in every wordlist. Break the "
                            "pattern.",
                        )]
    return []


def check_sequences(password: str) -> List[Finding]:
    lowered = password.lower()
    for series in (ALPHABET, DIGITS):
        for line in (series, series[::-1]):
            for start in range(len(lowered) - 3):
                for end in range(len(lowered), start + 3, -1):
                    run = lowered[start:end]
                    if run in line:
                        return [Finding(
                            "sequence", "high",
                            'Contains the sequence "{}".'.format(run),
                            "Counting up or down is the first thing guessed.",
                        )]
    return []


def check_repeats(password: str) -> List[Finding]:
    findings = []

    repeated_char = re.search(r"(.)\1{2,}", password)
    if repeated_char:
        findings.append(Finding(
            "repeated_character", "medium",
            'The character "{}" repeats {} times in a row.'.format(
                repeated_char.group(1), len(repeated_char.group(0))),
            "A repeat lengthens the password without widening the search.",
        ))

    # A block repeated 2+ times, e.g. "abcabcabc" or "lolololol". The block has
    # to be shorter than half the password, otherwise every password "repeats"
    # its own single copy.
    repeated_block = re.fullmatch(r"(.{2,8}?)\1+", password)
    if repeated_block:
        findings.append(Finding(
            "repeated_block", "high",
            'The whole password is "{}" repeated.'.format(
                repeated_block.group(1)),
            "Its real strength is the length of one block, not the total.",
        ))

    return findings


def check_years(password: str) -> List[Finding]:
    # Computed, not hardcoded: a fixed cutoff silently stops matching next year.
    latest = date.today().year + 1
    for match in re.finditer(r"(?:19|20)\d{2}", password):
        year = int(match.group())
        if 1900 <= year <= latest:
            return [Finding(
                "year", "medium",
                'Contains "{}", which reads as a year.'.format(year),
                "Birth years and graduation years are guessed before random "
                "digits are.",
            )]
    return []


def check_charset(password: str) -> List[Finding]:
    if not password:
        return []
    if password.isdigit():
        return [Finding(
            "digits_only", "high",
            "Digits only, so each character carries very little.",
            "Mix in letters, or make it considerably longer.",
        )]
    if password.isalpha() and password.islower():
        return [Finding(
            "lowercase_only", "low",
            "Lowercase letters only.",
            "Not a problem by itself at this length -- more words beats more "
            "symbols.",
        )]
    return []


ALL_CHECKS = (
    check_length,
    check_common,
    check_substitutions,
    check_keyboard_walk,
    check_sequences,
    check_repeats,
    check_years,
    check_charset,
)


def analyse(password: str) -> List[Finding]:
    """Run every local check and collect the findings."""
    findings = []
    for check in ALL_CHECKS:
        findings.extend(check(password))
    return findings
