"""Tests for the wiring. Invented passwords, no network."""

import breach
import report
import auditor


def test_offline_mode_never_calls_the_network(monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("the network must not be touched in offline mode")

    monkeypatch.setattr(breach.requests, "get", explode)
    rating = auditor.audit("Tr0ubled-Marmot-Fjord-91", offline=True)

    assert rating.unverified is True
    assert "offline" in rating.breach.error


def test_offline_mode_cannot_produce_a_top_rating():
    assert auditor.audit("Tr0ubled-Marmot-Fjord-91", offline=True).verdict \
        == report.GOOD


def test_a_crash_in_the_breach_check_becomes_unknown(monkeypatch):
    monkeypatch.setattr(breach, "check_breach",
                        lambda pw: 1 / 0)

    result = auditor.run_breach_check("Tr0ubled-Marmot-Fjord-91")

    assert result.status == breach.UNKNOWN
    assert "ZeroDivisionError" in result.error


def test_an_unwritten_breach_check_becomes_unknown(monkeypatch):
    def not_written(password):
        raise NotImplementedError

    monkeypatch.setattr(breach, "check_breach", not_written)

    assert auditor.run_breach_check("x").status == breach.UNKNOWN


def test_error_text_never_contains_the_password(monkeypatch):
    secret = "Tr0ubled-Marmot-Fjord-91"

    def leaky(password):
        raise RuntimeError("failed while sending " + password)

    monkeypatch.setattr(breach, "check_breach", leaky)
    result = auditor.run_breach_check(secret)

    assert secret not in result.error


def test_a_common_password_fails(monkeypatch):
    monkeypatch.setattr(breach, "check_breach",
                        lambda pw: breach.BreachResult(breach.NOT_FOUND))

    assert auditor.audit("password").verdict == report.FAIL


def test_a_password_argument_is_refused():
    assert auditor.main(["hunter2"]) == auditor.EXIT_USAGE


def test_the_parser_has_no_password_option():
    options = {action.dest for action in auditor.build_parser()._actions}
    assert "password" not in options
    assert "pass" not in options
