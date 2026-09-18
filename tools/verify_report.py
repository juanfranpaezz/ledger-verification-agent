"""CLI over the Phase-1 deterministic verifier. Prints the verdict a reviewer can re-derive.

Usage::

    py -m tools.verify_report --corpus recorded --half clean
    py -m tools.verify_report --corpus recorded --half tampered --json
    py -m tools.verify_report --corpus adversarial --case overdraft_account
    py -m tools.verify_report --corpus recorded --half clean --mldsa-openssl

Exit codes, chosen so the tool is usable as a gate:

* ``0`` - verdict OK: every check ran and nothing was violated.
* ``1`` - verdict TAMPERED: at least one invariant was proven broken. This is the
  CORRECT and expected exit for the tampered fixture.
* ``2`` - verdict INCOMPLETE: a check had no data. Never treated as a pass.
* ``3`` - the tool itself could not run (bad arguments, missing corpus).

``--mldsa-openssl`` is the explicit opt-in to the OpenSSL-CLI signature backend. It
is off by default so the verdict does not silently change between machines; without
it the signature plane reports ``UNVERIFIED-SIGNATURE`` and says why.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# src-layout bootstrap: the package is not installed in Phase 1 (pyproject ships zero
# runtime dependencies and nobody pip-installs it to run a checker). pytest gets this
# from [tool.pytest.ini_options] pythonpath; a bare `py -m tools.verify_report` does not.
_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from ledger_verification_agent.deterministic_verifier import check_all  # noqa: E402
from ledger_verification_agent.ledger_snapshot import load_adversarial, load_recorded  # noqa: E402
from ledger_verification_agent.verdict import (  # noqa: E402
    VERDICT_INCOMPLETE,
    VERDICT_OK,
    VERDICT_TAMPERED,
    LedgerVerdict,
)

EXIT_OK = 0
EXIT_TAMPERED = 1
EXIT_INCOMPLETE = 2
EXIT_TOOL_ERROR = 3


def render(result: LedgerVerdict) -> str:
    lines = [
        "LEDGER VERIFICATION - deterministic checker (no model involved)",
        "subject: " + result.subject,
        "verdict: " + result.verdict,
        "violations: " + str(result.violation_count),
        "",
    ]
    for check in result.checks:
        lines.append(check.check + ": " + check.status + " (" + str(check.violation_count) + " violations)")
        lines.append("    examined: " + json.dumps(dict(check.examined), default=str))
        for note in check.notes:
            lines.append("    note: " + note)
        for violation in check.violations:
            lines.append("    VIOLATION [" + violation.code + "] " + violation.message)
            for citation in violation.citations:
                lines.append("        cite " + citation.ref + " <- " + citation.source
                             + (" (" + citation.detail + ")" if citation.detail else ""))
        lines.append("")
    signature = result.signature
    lines.append("checkpoint signature: " + signature.status
                 + " (backend " + signature.backend + ")")
    if signature.reason:
        lines.append("    " + signature.reason)
    if signature.structural:
        lines.append("    structural: " + json.dumps(dict(signature.structural), default=str))
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Phase-1 deterministic ledger verifier")
    parser.add_argument("--corpus", choices=("recorded", "adversarial"), default="recorded")
    parser.add_argument("--half", choices=("clean", "tampered"), default="clean")
    parser.add_argument("--case", default=None, help="adversarial fixture name, without .json")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument(
        "--mldsa-openssl",
        action="store_true",
        help="opt in to the OpenSSL >= 3.5 CLI backend for the ML-DSA signature",
    )
    args = parser.parse_args(argv)

    backend = None
    if args.mldsa_openssl:
        from ledger_verification_agent.mldsa_openssl_backend import OpensslCliMlDsaBackend

        candidate = OpensslCliMlDsaBackend()
        if not candidate.available():
            print(
                "ERROR: --mldsa-openssl was requested but no openssl >= 3.5 is on PATH",
                file=sys.stderr,
            )
            return EXIT_TOOL_ERROR
        backend = candidate

    try:
        if args.corpus == "recorded":
            snapshot = load_recorded(args.half)
        else:
            if not args.case:
                print("ERROR: --corpus adversarial needs --case", file=sys.stderr)
                return EXIT_TOOL_ERROR
            snapshot = load_adversarial(args.case)
    except (OSError, ValueError, KeyError) as exc:
        print("ERROR: could not load the corpus: " + str(exc), file=sys.stderr)
        return EXIT_TOOL_ERROR

    result = check_all(snapshot, signature_backend=backend)
    print(json.dumps(result.as_dict(), indent=2, default=str) if args.as_json else render(result))

    if result.verdict == VERDICT_OK:
        return EXIT_OK
    if result.verdict == VERDICT_TAMPERED:
        return EXIT_TAMPERED
    if result.verdict == VERDICT_INCOMPLETE:
        return EXIT_INCOMPLETE
    return EXIT_TOOL_ERROR


if __name__ == "__main__":
    sys.exit(main())
