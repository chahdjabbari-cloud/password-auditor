"""Turn findings into a verdict, and the verdict into terminal output.

Note what this module does NOT take: the password. It is given the length and
a list of Findings, never the secret itself. Formatting code is where strings
get interpolated, logged and accidentally printed, so the password simply
never arrives here.
"""

import os
import sys
import textwrap
from typing import List, NamedTuple

import breach as breach_module
from rules import Finding

FAIL = "FAIL"
WEAK = "WEAK"
FAIR = "FAIR"
GOOD = "GOOD"
STRONG = "STRONG"

# Worst first; used for ordering the issue list and for picking a verdict.
SEVERITY_ORDER = ("fatal", "high", "medium", "low")

# Length sets the ceiling, and the other findings subtract from it. This is
# the shape NIST SP 800-63B argues for: length is the primary control, and
# composition rules ("must contain a symbol") are explicitly discouraged
# because they push people toward predictable patterns like "Password1!".
LENGTH_SCORES = ((20, 100), (16, 95), (12, 75), (8, 45))

PENALTIES = {"fatal": 100, "high": 35, "medium": 15, "low": 5}

# Length findings are informational here: their cost is already in the base
# score, so charging for them twice would punish a short password once for
# being short and again for being short.
LENGTH_CODES = ("too_short", "short", "moderate_length")

VERDICT_THRESHOLDS = ((85, STRONG), (65, GOOD), (45, FAIR), (0, WEAK))

# An unverified password must never be presented as a top result. Capping at
# GOOD keeps "we could not check this" visibly short of "this is fine".
UNVERIFIED_CAP = GOOD

COLORS = {
    FAIL: "\033[1;31m",    # bold red
    WEAK: "\033[31m",      # red
    FAIR: "\033[33m",      # yellow
    GOOD: "\033[32m",      # green
    STRONG: "\033[1;32m",  # bold green
}
RESET = "\033[0m"

LABEL_WIDTH = 18
RULE_WIDTH = 64
TEXT_WIDTH = RULE_WIDTH + 2  # the rule starts at column 2
ISSUE_INDENT = " " * 13      # width of "    [medium] "


class Rating(NamedTuple):
    verdict: str
    score: int
    findings: List[Finding]
    breach: "breach_module.BreachResult"
    unverified: bool  # the breach check did not run; verdict is provisional


def base_score(length: int) -> int:
    for threshold, score in LENGTH_SCORES:
        if length >= threshold:
            return score
    return 0


def rate(length: int, findings, breach_result) -> Rating:
    """Combine local findings and the breach result into one verdict."""
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    unverified = breach_result.status == breach_module.UNKNOWN

    score = base_score(length)
    for finding in ordered:
        if finding.code not in LENGTH_CODES:
            score -= PENALTIES[finding.severity]
    score = max(0, min(100, score))

    # A breached password fails outright. No length and no amount of variety
    # rescues a password that is already in an attacker's dictionary.
    if breach_result.status == breach_module.BREACHED:
        return Rating(FAIL, 0, ordered, breach_result, unverified)

    if any(f.severity == "fatal" for f in ordered):
        return Rating(FAIL, 0, ordered, breach_result, unverified)

    verdict = WEAK
    for threshold, name in VERDICT_THRESHOLDS:
        if score >= threshold:
            verdict = name
            break

    if unverified and verdict == STRONG:
        verdict = UNVERIFIED_CAP

    return Rating(verdict, score, ordered, breach_result, unverified)


def use_color(stream=None) -> bool:
    """Colour only when a human is looking at a terminal that supports it."""
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):  # https://no-color.org/
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False  # piped to a file or another program: keep it plain
    if os.name == "nt":
        return _enable_windows_ansi()
    return True


def _enable_windows_ansi() -> bool:
    """Ask the Windows console to interpret ANSI escapes.

    Windows 10 and later can do it, but not by default for every host, and an
    unsupported console prints the raw escape bytes as garbage. Returns
    whether colour is safe to emit.
    """
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        STD_OUTPUT_HANDLE = -11
        handle = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(
            handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    except Exception:
        return False


def _row(label: str, value: str) -> str:
    return "  {}{}".format(label.ljust(LABEL_WIDTH), value)


def _breach_line(result) -> str:
    if result.status == breach_module.BREACHED:
        return "FOUND in known breaches, {:,} times".format(result.count)
    if result.status == breach_module.NOT_FOUND:
        return "not found in known breaches"
    return "COULD NOT BE CHECKED ({})".format(result.error or "unknown reason")


def render(rating: Rating, length: int, color: bool = None) -> str:
    """Build the whole report as one string."""
    if color is None:
        color = use_color()

    lines = [
        "",
        "  Password audit",
        "  " + "-" * RULE_WIDTH,
        _row("Length", "{} characters".format(length)),
        _row("Local checks", "{} issue(s) found".format(len(rating.findings))
             if rating.findings else "no issues found"),
        _row("Breach check", _breach_line(rating.breach)),
        "",
    ]

    if rating.findings:
        lines.append("  Issues")
        for finding in rating.findings:
            # Wrapped by hand rather than left to the terminal: a terminal
            # breaks at its own width and loses the indent, which turns the
            # aligned columns into a paragraph.
            lines.extend(textwrap.wrap(
                finding.detail, width=TEXT_WIDTH,
                initial_indent="    [{}] ".format(finding.severity.ljust(6)),
                subsequent_indent=ISSUE_INDENT))
            lines.extend(textwrap.wrap(
                "Fix: " + finding.fix, width=TEXT_WIDTH,
                initial_indent=ISSUE_INDENT,
                subsequent_indent=ISSUE_INDENT + "     "))
            lines.append("")

    verdict = rating.verdict
    if color:
        verdict = COLORS[rating.verdict] + verdict + RESET

    lines.append("  " + "-" * RULE_WIDTH)
    lines.append(_row("Verdict", verdict))
    # No score next to a FAIL: the verdict is categorical, and "0/100"
    # invites an argument about the arithmetic instead of about the password.
    if rating.verdict != FAIL:
        lines.append(_row("Score", "{}/100".format(rating.score)))

    if rating.unverified:
        lines.append("")
        lines.append("  The breach check did not run, so this password has NOT been")
        lines.append("  compared against known breaches. Treat the verdict above as")
        lines.append("  provisional: a breached password can still look strong here.")

    lines.append("")
    return "\n".join(lines)
