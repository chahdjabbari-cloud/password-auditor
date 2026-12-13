"""Tests for the rating and the rendered output.

No passwords appear here at all -- report.py is only ever given a length.
"""

import breach
import report
from rules import Finding


def finding(severity, code="example"):
    return Finding(code, severity, "detail text", "fix text")


NOT_FOUND = breach.BreachResult(breach.NOT_FOUND)
UNKNOWN = breach.BreachResult(breach.UNKNOWN, error="network unreachable")
BREACHED = breach.BreachResult(breach.BREACHED, count=24230577)


# --- scoring ----------------------------------------------------------------

def test_length_sets_the_ceiling():
    assert report.base_score(25) == 100
    assert report.base_score(16) == 95
    assert report.base_score(12) == 75
    assert report.base_score(8) == 45
    assert report.base_score(4) == 0


def test_clean_long_password_is_strong():
    assert report.rate(24, [], NOT_FOUND).verdict == report.STRONG


def test_length_findings_are_not_charged_twice():
    # "moderate_length" describes the base score; it must not also subtract.
    with_note = report.rate(12, [finding("low", "moderate_length")], NOT_FOUND)
    without = report.rate(12, [], NOT_FOUND)
    assert with_note.score == without.score


def test_a_high_severity_issue_drops_the_verdict():
    rating = report.rate(12, [finding("high", "keyboard_walk")], NOT_FOUND)
    assert rating.score == 40
    assert rating.verdict == report.WEAK


def test_score_never_goes_below_zero():
    many = [finding("high") for _ in range(10)]
    assert report.rate(12, many, NOT_FOUND).score == 0


def test_findings_are_ordered_worst_first():
    rating = report.rate(20, [finding("low"), finding("fatal"),
                              finding("medium"), finding("high")], NOT_FOUND)
    assert [f.severity for f in rating.findings] == \
        ["fatal", "high", "medium", "low"]


# --- the two rules that must never bend -------------------------------------

def test_a_breached_password_always_fails():
    rating = report.rate(64, [], BREACHED)
    assert rating.verdict == report.FAIL


def test_a_fatal_finding_always_fails():
    assert report.rate(64, [finding("fatal")], NOT_FOUND).verdict == report.FAIL


def test_an_unchecked_password_is_never_strong():
    rating = report.rate(64, [], UNKNOWN)
    assert rating.verdict == report.GOOD
    assert rating.unverified is True


def test_an_unchecked_password_is_not_promoted_either():
    rating = report.rate(12, [finding("high")], UNKNOWN)
    assert rating.verdict == report.WEAK


def test_a_successful_check_is_not_marked_unverified():
    assert report.rate(24, [], NOT_FOUND).unverified is False


# --- rendering --------------------------------------------------------------

def test_render_states_the_breach_outcome():
    text = report.render(report.rate(24, [], NOT_FOUND), 24, color=False)
    assert "not found in known breaches" in text
    assert "STRONG" in text


def test_render_shows_the_breach_count():
    text = report.render(report.rate(24, [], BREACHED), 24, color=False)
    assert "24,230,577" in text
    assert "FAIL" in text


def test_render_warns_loudly_when_the_check_failed():
    text = report.render(report.rate(24, [], UNKNOWN), 24, color=False)
    assert "COULD NOT BE CHECKED" in text
    assert "network unreachable" in text
    assert "provisional" in text
    assert "NOT been" in text


def test_render_lists_issues_with_fixes():
    rating = report.rate(12, [finding("high", "keyboard_walk")], NOT_FOUND)
    text = report.render(rating, 12, color=False)
    assert "detail text" in text
    assert "Fix: fix text" in text


def test_no_escape_codes_without_color():
    text = report.render(report.rate(24, [], NOT_FOUND), 24, color=False)
    assert "\033" not in text


def test_color_wraps_only_the_verdict():
    text = report.render(report.rate(24, [], NOT_FOUND), 24, color=True)
    assert report.COLORS[report.STRONG] + "STRONG" + report.RESET in text
    assert text.count("\033[0m") == 1


def test_color_is_off_when_output_is_piped():
    class NotATerminal:
        def isatty(self):
            return False

    assert report.use_color(NotATerminal()) is False


def test_no_color_environment_variable_is_respected(monkeypatch):
    class Terminal:
        def isatty(self):
            return True

    monkeypatch.setenv("NO_COLOR", "1")
    assert report.use_color(Terminal()) is False


def test_long_issue_text_is_wrapped_to_the_rule_width():
    long_finding = Finding("x", "high", "detail " * 30, "fix " * 30)
    text = report.render(report.rate(12, [long_finding], NOT_FOUND), 12,
                         color=False)
    assert max(len(line) for line in text.splitlines()) <= report.TEXT_WIDTH


def test_no_score_is_shown_next_to_a_fail():
    text = report.render(report.rate(8, [finding("fatal")], NOT_FOUND), 8,
                         color=False)
    assert "Score" not in text
