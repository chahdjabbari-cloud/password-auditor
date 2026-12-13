"""Command-line password strength auditor.

Run it with no arguments:  python auditor.py

The password is read with getpass, so it is not echoed, not kept in shell
history, and not visible in the process list -- unlike an argument, which
every other user on the machine can read out of `ps`, and which your shell
writes to disk. There is deliberately no option to pass one.
"""

import argparse
import getpass
import sys

import breach
import report
import rules

PROMPT = "Password (not shown as you type): "

# Shell convention: 0 means "nothing to act on".
EXIT_OK = 0
EXIT_WEAK = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130  # 128 + SIGINT, what a shell reports for Ctrl-C

PASSING_VERDICTS = (report.GOOD, report.STRONG)


def run_breach_check(password: str, offline: bool = False):
    """Look the password up, converting every failure into UNKNOWN.

    Wrapped broadly on purpose. A bug or an unexpected exception in the
    network path must not crash the audit, and -- far more important -- must
    not be mistaken for "not breached". Everything that is not a clear answer
    comes back as UNKNOWN, which the report shows as an unchecked password.
    """
    if offline:
        return breach.BreachResult(
            breach.UNKNOWN, error="skipped: --offline was given")

    try:
        return breach.check_breach(password)
    except NotImplementedError:
        return breach.BreachResult(
            breach.UNKNOWN, error="check_breach() is not written yet")
    except Exception as exc:
        # The class name only. An exception's message can carry request
        # details, and this string gets printed.
        return breach.BreachResult(
            breach.UNKNOWN, error="unexpected {}".format(type(exc).__name__))


def audit(password: str, offline: bool = False) -> report.Rating:
    """Run every check against one password and return the rating."""
    findings = rules.analyse(password)
    breach_result = run_breach_check(password, offline)
    # Only the length travels onward: see the note at the top of report.py.
    return report.rate(len(password), findings, breach_result)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditor",
        description="Audit the strength of a password you type in.",
        epilog="The password cannot be passed as an argument, by design.",
    )
    parser.add_argument(
        "--offline", action="store_true",
        help="skip the breach lookup; the result is then marked unverified",
    )
    parser.add_argument("leftovers", nargs="*", help=argparse.SUPPRESS)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.leftovers:
        sys.stderr.write(
            "auditor: this tool takes no password argument.\n"
            "  A command-line argument is visible to other users via the\n"
            "  process list and is written to your shell history file.\n"
            "  Run 'python auditor.py' and type it at the prompt instead.\n")
        return EXIT_USAGE

    try:
        password = getpass.getpass(PROMPT)
    except (KeyboardInterrupt, EOFError):
        sys.stderr.write("\nCancelled.\n")
        return EXIT_INTERRUPTED

    try:
        rating = audit(password, offline=args.offline)
        length = len(password)
    finally:
        # Not a security guarantee -- CPython may keep the string alive, and
        # immutable strings cannot be wiped in place. It does mean the rest of
        # this function literally cannot reach the password.
        del password

    print(report.render(rating, length))
    return EXIT_OK if rating.verdict in PASSING_VERDICTS else EXIT_WEAK


if __name__ == "__main__":
    sys.exit(main())
