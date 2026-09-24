"""AC-0.4 honesty sweep: re-runnable, fail-closed, at the FROZEN scope.

Plan reference: manifest v1 AC-0.4 (unchanged by v2 and v2.1), labelled
[PROSE - what counts as an assertion] by v2 section A8 item 1.

THE FROZEN CRITERION, quoted so nobody has to trust this docstring:

    "Given the prepared-application corpus, when the sweep runs, then
     false_python_ledgermind_sentences == 0 remain. Checker:
     rg -i "ledgermind.{0,60}(python|fastapi)|(python|fastapi).{0,60}ledgermind" meta/
     returns only lines that are corrections or this plan."

WHY THIS FILE EXISTS. The run of record scored AC-0.4 MET after narrowing the scope
from meta/ to meta/jobhunt-usa/. An independent verifier re-ran it as frozen and the
narrowing turned out to have hidden a real instance of exactly what the criterion
hunts. A one-shot prose classification is not re-runnable and cannot be re-derived by
anyone else, so the classification now lives in a DATA file a verifier can read, and
this module is the runner over it.

HOW THE JUDGMENT IS BOUNDED (the [PROSE] half made auditable, not automated):

* The sweep NEVER decides that a sentence is honest. It looks a line up in the
  allowlist. Anything it cannot find is reported UNCLASSIFIED and fails the run.
* An allowlist entry is pinned to the NORMALISED TEXT of the line, not to its line
  number. Edit the line and the entry stops matching, so the edited line comes back
  UNCLASSIFIED and must be re-judged. Failing closed is the point.
* Files split into OUTWARD (something a third party could receive: a prepared
  application, an answer file, interview copy, CV copy) and INTERNAL (analyses,
  plans, verifier reports, progress logs, archived transcripts). Only OUTWARD matches
  need a line-level entry. INTERNAL matches are cleared as a class, which is the
  carve-out the criterion writes into itself ("corrections or this plan").

NAMED BLIND SPOT, stated not buried: because INTERNAL files are cleared as a class, a
NEW false sentence written into an internal document is invisible to this sweep. That
is demonstrated, not asserted, in tests/test_honesty_sweep_allowlist.py
(test_the_named_blind_spot_is_real_an_internal_offender_is_NOT_caught). The
outward-glob list in the allowlist is therefore the load-bearing judgment in the whole
instrument: a file misfiled as internal is a hole. Review THAT list first.

Usage::

    py -m tools.honesty_sweep --corpus-root "c:/dev/mejora de la AI"
    py -m tools.honesty_sweep --corpus-root <tree> --scope meta/ --allowlist <json>

Exit codes: 0 = every match cleared (AC-0.4 mechanical leg MET), 1 = at least one
flagged or unclassified match (NOT MET), 2 = the checker itself could not run.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

# The frozen checker, verbatim. Do not "improve" it: it is the criterion.
FROZEN_PATTERN = r"ledgermind.{0,60}(python|fastapi)|(python|fastapi).{0,60}ledgermind"
FROZEN_SCOPE = "meta/"

DEFAULT_ALLOWLIST = (
    Path(__file__).resolve().parents[1] / "docs" / "evidence" / "honesty-sweep-allowlist.json"
)

# Classes that CLEAR a match. Anything else flags.
CLEARING_CLASSES = ("accurate", "correction", "honest-adjacency", "internal-discussion")

# --- O4: the evidence field is ENFORCED, not decorative ------------------------------ #
# Until 2026-09-22 ``evidence`` was free text nobody read: an entry with NO evidence at all
# cleared a line exactly as well as one that cited its artifact, so the allowlist could wave
# anything through and the reviewer had no mechanical trace of why. An entry of a CLEARING
# class must now carry evidence or it does not clear - it falls to UNCLASSIFIED, which fails
# the run. A FLAGGING class is unaffected: it counts against the criterion either way.
#: Minimum length, after whitespace normalisation, for evidence to count as written at all.
#: A FLOOR, not a proof of quality - see the honest limit in ``evidence_is_sufficient``.
MIN_EVIDENCE_CHARS = 12
#: Exact (case-folded, punctuation-stripped) strings that are a placeholder, never evidence.
EVIDENCE_PLACEHOLDERS = frozenset(
    {"", "todo", "tbd", "na", "n a", "none", "ok", "yes", "no", "obvious", "see above", "x", "?"}
)


def evidence_is_sufficient(entry) -> bool:
    """True when a CLEARING entry carries evidence that was actually written.

    HONEST LIMIT, stated because an unstated one is how an instrument goes inert: this
    checks that evidence EXISTS and is not a placeholder. It does NOT verify that the
    sentence is true, nor that the artifact it cites says what it claims - a determined
    author can still write a plausible line. What it removes is the silent case: clearing
    with nothing at all, which is what O4 was raised about. An entry of a FLAGGING class is
    not subject to this, since it does not clear anything.
    """
    if entry.get("class") not in CLEARING_CLASSES:
        return True
    text = " ".join(str(entry.get("evidence", "")).split())
    stripped = "".join(ch if ch.isalnum() else " " for ch in text.lower())
    if " ".join(stripped.split()) in EVIDENCE_PLACEHOLDERS:
        return False
    return len(text) >= MIN_EVIDENCE_CHARS


def normalise_line(text: str) -> str:
    """Whitespace-insensitive, case-preserving. Reformatting must not silently re-clear."""
    return " ".join(text.split())


def line_key(text: str) -> str:
    return hashlib.sha256(normalise_line(text).encode("utf-8")).hexdigest()


def normalise_path(raw: str) -> str:
    return raw.replace("\\", "/")


def scan_python(corpus_root: Path, scope: str) -> list:
    """The DEFAULT engine: the frozen pattern applied by Python's re, no external binary.

    WHY THIS IS THE DEFAULT AND NOT rg. Measured on this machine 2026-09-13: ``rg`` is
    NOT an executable on PATH here. Inside a Claude Code bash session it resolves to a
    SHELL FUNCTION that proxies to the bundled ripgrep inside claude.exe
    (``type rg`` -> "rg is a function"), so ``shutil.which("rg")`` returns None and any
    plain subprocess, script or fresh terminal cannot run the frozen command at all.
    A checker that only runs inside one agent's shell is not re-derivable by a verifier,
    so the criterion's pattern is implemented here directly and the rg engine is kept as
    a cross-check (``--engine rg``, proven equal in tests).

    SEMANTICS MIRRORED, and the one that bites: the bundled rg returns the SAME 96 lines
    with and without ``--no-ignore`` on this corpus, i.e. it does NOT apply .gitignore -
    and that matters, because meta/jobhunt-usa/pipeline/answers/ IS gitignored
    (.gitignore:183) and is exactly where the prepared applications live. A stock rg on
    PATH, which does honour .gitignore, would silently skip the prepared-application
    corpus the criterion is about. This engine therefore reads ignored files too, and
    skips hidden (dot-prefixed) paths, which is what the bundled rg does by default.
    """
    regex = re.compile(FROZEN_PATTERN, re.IGNORECASE)
    base = corpus_root / scope
    matches = []
    if not base.exists():
        return matches
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(corpus_root).as_posix()
        if any(part.startswith(".") for part in rel.split("/")):
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                matches.append((rel, lineno, line))
    return matches


def run_ripgrep(corpus_root: Path, scope: str, rg_binary: str = "rg") -> list:
    """The frozen command, run as written, against a REAL rg binary. Cross-check engine."""
    resolved = shutil.which(rg_binary) or (rg_binary if Path(rg_binary).exists() else None)
    if resolved is None:
        raise RuntimeError("ripgrep binary not found: " + rg_binary)
    proc = subprocess.run(
        [resolved, "-i", "--no-heading", "-n", "--no-ignore", FROZEN_PATTERN, scope],
        cwd=str(corpus_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError("rg failed (exit " + str(proc.returncode) + "): " + proc.stderr.strip())
    matches = []
    for raw in proc.stdout.splitlines():
        if not raw.strip():
            continue
        head, _, rest = raw.partition(":")
        lineno_s, _, text = rest.partition(":")
        try:
            lineno = int(lineno_s)
        except ValueError:
            continue
        matches.append((normalise_path(head), lineno, text))
    return matches


def load_allowlist(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def is_outward(path: str, outward_globs) -> bool:
    return any(fnmatch.fnmatch(path, pattern) for pattern in outward_globs)


def classify(matches, allowlist: dict):
    """Return (cleared, flagged, unclassified) lists of dicts. Mutates nothing."""
    outward_globs = allowlist.get("outward_globs", [])
    index = {}
    for entry in allowlist.get("entries", []):
        index[(normalise_path(entry["path"]), entry["line_key"])] = entry

    cleared, flagged, unclassified = [], [], []
    for path, lineno, text in matches:
        record = {"path": path, "line": lineno, "excerpt": normalise_line(text)[:120]}
        if not is_outward(path, outward_globs):
            record["class"] = "internal-discussion"
            record["evidence"] = "not an outward artifact; cleared as a class by the criterion's carve-out"
            cleared.append(record)
            continue
        entry = index.get((path, line_key(text)))
        if entry is None:
            record["class"] = "UNCLASSIFIED"
            record["evidence"] = "outward file, no allowlist entry pinned to this exact line text"
            unclassified.append(record)
            continue
        if not evidence_is_sufficient(entry):
            # O4: a clearing class with no written evidence does NOT clear. Fail closed, and
            # say which entry has to be re-judged rather than dropping it quietly.
            record["class"] = "UNCLASSIFIED"
            record["evidence"] = (
                "allowlist entry of clearing class " + repr(entry.get("class"))
                + " carries no usable evidence (needs >= " + str(MIN_EVIDENCE_CHARS)
                + " written characters, not a placeholder), so it cannot clear this line"
            )
            unclassified.append(record)
            continue
        record["class"] = entry["class"]
        record["evidence"] = entry.get("evidence", "")
        record["note"] = entry.get("note", "")
        if entry["class"] in CLEARING_CLASSES:
            cleared.append(record)
        else:
            flagged.append(record)
    return cleared, flagged, unclassified


def report(cleared, flagged, unclassified, corpus_root: Path, scope: str, engine: str = "python") -> int:
    total = len(cleared) + len(flagged) + len(unclassified)
    print("AC-0.4 HONESTY SWEEP - frozen scope, fail-closed allowlist")
    print("corpus_root: " + str(corpus_root))
    print("scope: " + scope)
    print("engine: " + engine)
    print("pattern: " + FROZEN_PATTERN)
    print("matched_lines: " + str(total))
    print("cleared: " + str(len(cleared)))
    print("flagged: " + str(len(flagged)))
    print("unclassified: " + str(len(unclassified)))
    print("")
    for record in flagged:
        print("FLAGGED   [" + record["class"] + "] " + record["path"] + ":" + str(record["line"]))
        print("          " + record["excerpt"])
        if record.get("evidence"):
            print("          evidence: " + record["evidence"])
    for record in unclassified:
        print("UNCLASSIFIED " + record["path"] + ":" + str(record["line"]))
        print("          " + record["excerpt"])
        # WHY it is unclassified. Without this an entry rejected for missing evidence looks
        # identical to a line nobody ever classified, and the operator cannot act on it.
        if record.get("evidence"):
            print("          evidence: " + record["evidence"])
    remaining = len(flagged) + len(unclassified)
    print("")
    print("false_python_ledgermind_sentences: " + str(remaining))
    if remaining == 0:
        print("AC_0_4: MET (mechanical leg; the [PROSE] half is not self-signed)")
        return 0
    print("AC_0_4: NOT MET")
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AC-0.4 honesty sweep at the frozen scope")
    parser.add_argument("--corpus-root", required=True)
    parser.add_argument("--scope", default=FROZEN_SCOPE)
    parser.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST))
    parser.add_argument("--engine", choices=("python", "rg"), default="python")
    parser.add_argument("--rg-binary", default="rg")
    args = parser.parse_args(argv)

    corpus_root = Path(args.corpus_root)
    if not corpus_root.exists():
        print("ERROR: corpus root does not exist: " + str(corpus_root), file=sys.stderr)
        return 2
    allowlist_path = Path(args.allowlist)
    if not allowlist_path.exists():
        print("ERROR: allowlist missing: " + str(allowlist_path), file=sys.stderr)
        return 2
    try:
        if args.engine == "rg":
            matches = run_ripgrep(corpus_root, args.scope, args.rg_binary)
        else:
            matches = scan_python(corpus_root, args.scope)
    except RuntimeError as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 2
    cleared, flagged, unclassified = classify(matches, load_allowlist(allowlist_path))
    return report(cleared, flagged, unclassified, corpus_root, args.scope, args.engine)


if __name__ == "__main__":
    sys.exit(main())
