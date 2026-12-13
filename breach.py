"""Have I Been Pwned lookup, using the range API's k-anonymity model.

The only part of this project that touches the network, and the only reason
the design is interesting:

  1. SHA-1 the password locally.
  2. Send the FIRST 5 hex characters of that hash. Nothing else.
  3. The server answers with every hash suffix it holds that starts with those
     5 characters -- several hundred to a few thousand of them.
  4. Compare the remaining 35 characters locally.

The server therefore learns a bucket containing roughly 1/1,048,576 of the
hash space, and cannot tell which member of that bucket -- if any -- you asked
about. It never sees the password, and never sees enough of the hash to
reverse or confirm one.

SHA-1 is used because that is the API's format. It is broken for signatures;
that is irrelevant here, since nothing is being authenticated -- it is only an
index into a public bucket.
"""

import hashlib
from typing import NamedTuple, Optional

import requests

API_URL = "https://api.pwnedpasswords.com/range/"
TIMEOUT_SECONDS = 10

# Generic, with no identifying detail. The API asks clients to identify
# themselves; it has no business knowing who is running this.
USER_AGENT = "password-strength-auditor"

# Three states, never two. "I could not check" must stay distinct from "not
# found", or a failed network call silently reads as a clean bill of health.
BREACHED = "BREACHED"
NOT_FOUND = "NOT_FOUND"
UNKNOWN = "UNKNOWN"

PREFIX_LENGTH = 5


class BreachResult(NamedTuple):
    status: str                   # BREACHED | NOT_FOUND | UNKNOWN
    count: int = 0                # times seen in breach corpora; 0 unless BREACHED
    error: Optional[str] = None   # why the check failed; only set on UNKNOWN


def split_hash(password: str):
    """Return (prefix, suffix) of the password's uppercase SHA-1 hex digest.

    The prefix is the first 5 characters -- the only part that may be sent.
    The suffix is the remaining 35, which must never leave this process.

    Returning both from one place keeps the split in a single tested
    function, so no caller gets to slice the hash by hand and send 6
    characters by accident.
    """
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:PREFIX_LENGTH], digest[PREFIX_LENGTH:]


def _records(body: str):
    """Yield (uppercase suffix, count) for each line of the response body.

    Raises ValueError on anything that is not in "<suffix>:<count>" form, so
    check_breach can treat a malformed body like any other failure instead of
    reading a half-parsed answer as "not found".
    """
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        candidate, separator, count_text = line.partition(":")
        if not separator:
            raise ValueError("line is not in <suffix>:<count> form")
        yield candidate.strip().upper(), int(count_text.strip())


def check_breach(password: str) -> BreachResult:
    """Ask HIBP whether this password appears in known breaches.

    Returns BREACHED with a count, NOT_FOUND, or UNKNOWN with a reason.
    Never raises: the caller has to be able to trust the status field.
    """
    prefix, suffix = split_hash(password)

    try:
        response = requests.get(
            API_URL + prefix,
            headers={
                # Pads the answer with fake entries so every response is
                # similar in size. Without it, response length leaks roughly
                # how many hashes share the prefix. Padding entries carry a
                # count of 0 and are skipped below.
                "Add-Padding": "true",
                "User-Agent": USER_AGENT,
            },
            timeout=TIMEOUT_SECONDS,
        )
    except requests.Timeout:
        return BreachResult(UNKNOWN, error="the breach API did not answer "
                                           "within {} seconds".format(TIMEOUT_SECONDS))
    except requests.ConnectionError:
        return BreachResult(UNKNOWN, error="could not reach the breach API")
    except requests.RequestException:
        # Parent of every requests error, so nothing escapes as a crash.
        return BreachResult(UNKNOWN, error="the breach lookup failed")

    # Checked explicitly rather than with raise_for_status(), so the status
    # code can go into the message. 429 means the API is rate-limiting us.
    if response.status_code != 200:
        return BreachResult(UNKNOWN, error="the breach API returned HTTP "
                                           "{}".format(response.status_code))

    try:
        for candidate, count in _records(response.text):
            # count == 0 is a padding entry, never a real breached password:
            # nothing can have been seen zero times.
            if count > 0 and candidate == suffix:
                return BreachResult(BREACHED, count=count)
    except ValueError:
        return BreachResult(UNKNOWN, error="could not read the breach API's answer")

    return BreachResult(NOT_FOUND)
