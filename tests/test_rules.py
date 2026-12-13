"""Tests for the offline checks.

Every password in this file is invented for the test. None of them is, or has
ever been, anyone's real password.
"""

import pytest

import rules


def codes(password):
    """The set of Finding codes a password produces, for short assertions."""
    return {finding.code for finding in rules.analyse(password)}


# --- length -----------------------------------------------------------------

def test_below_minimum_is_fatal():
    findings = rules.check_length("Tb7x")
    assert [f.code for f in findings] == ["too_short"]
    assert findings[0].severity == "fatal"


def test_eight_characters_is_allowed_but_flagged():
    assert [f.code for f in rules.check_length("Tb7xQm2v")] == ["short"]


def test_long_password_has_no_length_finding():
    assert rules.check_length("Tr0ubled-Marmot-Fjord-91") == []


# --- common passwords -------------------------------------------------------

def test_exact_common_password():
    assert "common_password" in codes("password")


def test_common_password_is_case_insensitive():
    assert "common_password" in codes("PASSWORD")


def test_common_password_with_decoration_stripped():
    assert "common_with_affix" in codes("password123!")


def test_invented_password_is_not_common():
    assert "common_password" not in codes("Tr0ubled-Marmot-Fjord-91")


# --- leet substitutions -----------------------------------------------------

def test_leet_variants_undo_substitutions():
    assert "password" in rules.leet_variants("p@ssw0rd")


def test_leet_variants_try_both_readings_of_one():
    variants = rules.leet_variants("he11o")
    assert "hello" in variants
    assert "heiio" in variants


def test_leet_variants_give_up_past_the_cap():
    # Seven ambiguous characters would be 128 variants; the cap is 64.
    assert rules.leet_variants("1111111") == {"1111111"}


def test_substituted_common_password_is_caught():
    assert "leet_substitution" in codes("p@ssw0rd")


def test_substituted_common_password_with_digits():
    assert "leet_substitution" in codes("l3tm31n")


def test_real_word_is_not_a_substitution_match():
    assert "leet_substitution" not in codes("Tr0ubled-Marmot-Fjord-91")


# --- keyboard walks ---------------------------------------------------------

def test_qwerty_walk():
    assert "keyboard_walk" in codes("violetasdfgh")


def test_azerty_walk():
    assert "keyboard_walk" in codes("violetqsdfgh")


def test_reversed_walk():
    assert "keyboard_walk" in codes("violethgfdsa")


def test_no_walk_in_ordinary_words():
    assert "keyboard_walk" not in codes("Tr0ubled-Marmot-Fjord-91")


# --- sequences --------------------------------------------------------------

def test_digit_sequence():
    assert "sequence" in codes("marmot12345")


def test_letter_sequence():
    assert "sequence" in codes("marmotdefgh")


def test_descending_sequence():
    assert "sequence" in codes("marmot98765")


def test_three_digits_are_too_few_to_flag():
    assert "sequence" not in codes("marmot123")


# --- repeats ----------------------------------------------------------------

def test_repeated_character():
    assert "repeated_character" in codes("greenaaaapples")


def test_two_in_a_row_is_normal_spelling():
    assert "repeated_character" not in codes("greenapples")


def test_repeated_block():
    findings = rules.check_repeats("marmotmarmotmarmot")
    assert [f.code for f in findings] == ["repeated_block"]


def test_ordinary_passphrase_is_not_a_repeated_block():
    assert "repeated_block" not in codes("correcthorsebatterystaple")


# --- years ------------------------------------------------------------------

def test_year_is_flagged():
    assert "year" in codes("mountain1987goat")


def test_implausible_year_is_ignored():
    assert "year" not in codes("mountain2099goat")


def test_digits_that_are_not_a_year():
    assert "year" not in codes("mountain4573goat")


# --- character set ----------------------------------------------------------

def test_digits_only():
    assert "digits_only" in codes("847362514836")


def test_lowercase_only_is_only_a_low_severity_note():
    findings = rules.check_charset("correcthorsebatterystaple")
    assert [f.code for f in findings] == ["lowercase_only"]
    assert findings[0].severity == "low"


def test_mixed_characters_pass():
    assert rules.check_charset("Tr0ubled-Marmot-Fjord-91") == []


# --- the whole pass ---------------------------------------------------------

def test_strong_invented_password_has_no_findings():
    assert rules.analyse("Tr0ubled-Marmot-Fjord-91") == []


def test_empty_password_is_too_short_and_nothing_else():
    assert codes("") == {"too_short"}


@pytest.mark.parametrize("password", ["123456", "qwerty", "password1", "abc123"])
def test_classic_bad_passwords_all_produce_a_fatal_finding(password):
    severities = {f.severity for f in rules.analyse(password)}
    assert "fatal" in severities
