"""Tests for the breach check.

These never touch the network: requests.get is replaced with a fake. All
passwords here are invented.

Most of this file is RED until check_breach is written. That is on purpose --
it is the specification for the function.
"""

import pytest
import requests

import breach

# SHA-1 of the string "password", a published test value.
PASSWORD_PREFIX = "5BAA6"
PASSWORD_SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


class FakeResponse:
    """The three attributes of requests.Response that check_breach may use."""

    def __init__(self, text="", status_code=200):
        self.text = text
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("{} error".format(self.status_code))


class FakeGet:
    """Stands in for requests.get and records how it was called."""

    def __init__(self, response=None, raises=None):
        self.response = response
        self.raises = raises
        self.url = None
        self.kwargs = None

    def __call__(self, url, **kwargs):
        self.url = url
        self.kwargs = kwargs
        if self.raises is not None:
            raise self.raises
        return self.response


def install(monkeypatch, fake_get):
    monkeypatch.setattr(breach.requests, "get", fake_get)
    return fake_get


def body(*records):
    """Build a response body: ("ABC...", 3) -> "ABC...:3"."""
    return "\r\n".join("{}:{}".format(suffix, count) for suffix, count in records)


# --- split_hash (already written, so these pass now) ------------------------

def test_split_hash_known_value():
    assert breach.split_hash("password") == (PASSWORD_PREFIX, PASSWORD_SUFFIX)


def test_split_hash_lengths():
    prefix, suffix = breach.split_hash("Tr0ubled-Marmot-Fjord-91")
    assert len(prefix) == 5
    assert len(suffix) == 35


def test_split_hash_is_uppercase():
    prefix, suffix = breach.split_hash("Tr0ubled-Marmot-Fjord-91")
    assert (prefix + suffix).isupper() or (prefix + suffix).isdigit()


# --- the happy paths --------------------------------------------------------

def test_breached_password_reports_the_count(monkeypatch):
    install(monkeypatch, FakeGet(FakeResponse(body(
        ("0000000000000000000000000000000000A", 7),
        (PASSWORD_SUFFIX, 24230577),
        ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 2),
    ))))

    result = breach.check_breach("password")

    assert result.status == breach.BREACHED
    assert result.count == 24230577


def test_absent_password_is_not_found(monkeypatch):
    install(monkeypatch, FakeGet(FakeResponse(body(
        ("0000000000000000000000000000000000A", 7),
        ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 2),
    ))))

    assert breach.check_breach("Tr0ubled-Marmot-Fjord-91").status == breach.NOT_FOUND


def test_empty_response_is_not_found(monkeypatch):
    install(monkeypatch, FakeGet(FakeResponse("")))
    assert breach.check_breach("Tr0ubled-Marmot-Fjord-91").status == breach.NOT_FOUND


def test_matching_is_case_insensitive(monkeypatch):
    install(monkeypatch, FakeGet(FakeResponse(
        body((PASSWORD_SUFFIX.lower(), 15)))))

    assert breach.check_breach("password").status == breach.BREACHED


def test_padding_entries_are_ignored(monkeypatch):
    # Add-Padding fills the answer with fake suffixes, always at count 0.
    install(monkeypatch, FakeGet(FakeResponse(body((PASSWORD_SUFFIX, 0)))))

    assert breach.check_breach("password").status == breach.NOT_FOUND


# --- what actually goes over the wire ---------------------------------------

def test_only_the_prefix_is_sent(monkeypatch):
    # Not the string "password" here: USER_AGENT legitimately contains that
    # word, so a leak check against it would fail on the tool's own name.
    secret = "Tr0ubled-Marmot-Fjord-91"
    prefix, suffix = breach.split_hash(secret)
    fake = install(monkeypatch, FakeGet(FakeResponse("")))

    breach.check_breach(secret)

    assert fake.url == breach.API_URL + prefix
    sent = fake.url + repr(fake.kwargs)
    assert suffix not in sent.upper()
    assert secret not in sent


def test_the_requested_prefix_is_the_hash_prefix(monkeypatch):
    fake = install(monkeypatch, FakeGet(FakeResponse("")))

    breach.check_breach("password")

    assert fake.url == breach.API_URL + PASSWORD_PREFIX
    assert len(fake.url.rsplit("/", 1)[1]) == 5


def test_padding_header_is_requested(monkeypatch):
    fake = install(monkeypatch, FakeGet(FakeResponse("")))

    breach.check_breach("Tr0ubled-Marmot-Fjord-91")

    headers = {k.lower(): v for k, v in fake.kwargs.get("headers", {}).items()}
    assert headers.get("add-padding") == "true"
    assert headers.get("user-agent") == breach.USER_AGENT


def test_a_timeout_is_set(monkeypatch):
    fake = install(monkeypatch, FakeGet(FakeResponse("")))

    breach.check_breach("Tr0ubled-Marmot-Fjord-91")

    assert fake.kwargs.get("timeout")


# --- failure must never look like success -----------------------------------

@pytest.mark.parametrize("error", [
    requests.ConnectionError("no route to host"),
    requests.Timeout("timed out"),
    requests.RequestException("something else"),
])
def test_network_failure_is_unknown(monkeypatch, error):
    install(monkeypatch, FakeGet(raises=error))

    result = breach.check_breach("Tr0ubled-Marmot-Fjord-91")

    assert result.status == breach.UNKNOWN
    assert result.error


@pytest.mark.parametrize("status_code", [400, 429, 500, 503])
def test_http_error_is_unknown(monkeypatch, status_code):
    install(monkeypatch, FakeGet(FakeResponse("", status_code=status_code)))

    assert breach.check_breach("Tr0ubled-Marmot-Fjord-91").status == breach.UNKNOWN


def test_unparseable_body_is_unknown(monkeypatch):
    install(monkeypatch, FakeGet(FakeResponse("not a hash at all")))

    assert breach.check_breach("Tr0ubled-Marmot-Fjord-91").status == breach.UNKNOWN


def test_unknown_never_carries_a_count(monkeypatch):
    install(monkeypatch, FakeGet(raises=requests.Timeout("timed out")))

    assert breach.check_breach("Tr0ubled-Marmot-Fjord-91").count == 0
