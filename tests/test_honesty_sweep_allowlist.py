"""The AC-0.4 sweep, proven to return BOTH of its outcomes on realistic wiring.

An instrument is untrusted until it has been shown to fire and to stay silent on a
case that matches how it is really deployed. The real deployment is: walk a corpus
tree, find lines where LedgerMind and Python/FastAPI sit within 60 characters of each
other, and clear a line only if the allowlist pins that exact text.

Every test builds its own throwaway corpus in tmp_path with the same shape the real
one has (an outward answers directory plus an internal cache directory) and drives the
real sweep over it. Nothing here reads or writes the live meta/ corpus except the two
tests that only read the SHIPPED allowlist data file.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from tools import honesty_sweep as sweep

FALSE_SENTENCE = (
    "Despues hice LedgerMind, Java con una IA en Python/FastAPI: un agente con el que "
    "hablas natural para verificar cobros."
)
TRUE_SENTENCE = (
    "LedgerMind is the Java one, a double-entry payments core; in Python I built the "
    "booking agent and I am picking up FastAPI."
)

OUTWARD_REL = "meta/jobhunt-usa/pipeline/answers/a-fake-posting.local.json"
INTERNAL_REL = "meta/cache/_fake-analyzer-note.md"


def _corpus(tmp_path: Path, outward_text: str = "", internal_text: str = "") -> Path:
    root = tmp_path / "corpus"
    outward = root / OUTWARD_REL
    internal = root / INTERNAL_REL
    outward.parent.mkdir(parents=True, exist_ok=True)
    internal.parent.mkdir(parents=True, exist_ok=True)
    outward.write_text("first line, nothing to see\n" + outward_text + "\n", encoding="utf-8")
    internal.write_text("first line, nothing to see\n" + internal_text + "\n", encoding="utf-8")
    return root


def _allowlist(tmp_path: Path, entries) -> Path:
    path = tmp_path / "allowlist.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "outward_globs": ["meta/jobhunt-usa/*", "meta/cache/_evolve-alfred-*"],
                "entries": entries,
            }
        ),
        encoding="utf-8",
    )
    return path


def _run(root: Path, allowlist: Path) -> int:
    return sweep.main(["--corpus-root", str(root), "--scope", "meta/", "--allowlist", str(allowlist)])


def test_sweep_FIRES_on_a_planted_offender_in_an_outward_file(tmp_path, capsys):
    """The outcome that matters: a NEW false sentence nobody has classified yet."""
    root = _corpus(tmp_path, outward_text=FALSE_SENTENCE)
    exit_code = _run(root, _allowlist(tmp_path, []))
    out = capsys.readouterr().out
    assert exit_code == 1
    assert "false_python_ledgermind_sentences: 1" in out
    assert "AC_0_4: NOT MET" in out
    assert "UNCLASSIFIED " + OUTWARD_REL in out


def test_sweep_is_SILENT_when_the_only_match_is_pinned_as_accurate(tmp_path, capsys):
    """The other outcome, on the same wiring: a true sentence that is allowlisted."""
    root = _corpus(tmp_path, outward_text=TRUE_SENTENCE)
    entries = [
        {
            "path": OUTWARD_REL,
            "line_key": sweep.line_key(TRUE_SENTENCE),
            "class": "accurate",
            "evidence": "states LedgerMind is Java",
        }
    ]
    exit_code = _run(root, _allowlist(tmp_path, entries))
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "false_python_ledgermind_sentences: 0" in out
    assert "AC_0_4: MET" in out


def test_an_allowlisted_line_that_is_later_EDITED_falls_back_to_UNCLASSIFIED(tmp_path, capsys):
    """The pin is over the TEXT, so rewriting a cleared sentence re-opens it."""
    entries = [
        {
            "path": OUTWARD_REL,
            "line_key": sweep.line_key(TRUE_SENTENCE),
            "class": "accurate",
            "evidence": "states LedgerMind is Java",
        }
    ]
    allowlist = _allowlist(tmp_path, entries)
    edited = TRUE_SENTENCE.replace("I am picking up FastAPI", "LedgerMind runs on FastAPI")
    root = _corpus(tmp_path, outward_text=edited)
    exit_code = _run(root, allowlist)
    out = capsys.readouterr().out
    assert exit_code == 1
    assert "UNCLASSIFIED" in out


def test_whitespace_reformatting_alone_does_NOT_re_open_a_cleared_line(tmp_path, capsys):
    """The pin must survive re-wrapping, or the allowlist would be unusable in practice."""
    entries = [
        {
            "path": OUTWARD_REL,
            "line_key": sweep.line_key(TRUE_SENTENCE),
            "class": "accurate",
            "evidence": "states LedgerMind is Java",
        }
    ]
    reflowed = TRUE_SENTENCE.replace(" ", "   ").replace(";", ";\t")
    root = _corpus(tmp_path, outward_text=reflowed)
    assert _run(root, _allowlist(tmp_path, entries)) == 0
    assert "AC_0_4: MET" in capsys.readouterr().out


def test_a_flagging_class_does_NOT_clear_even_though_it_is_allowlisted(tmp_path, capsys):
    """sent-history is RECORDED, not forgiven. The entry exists and the run still fails."""
    root = _corpus(tmp_path, outward_text=FALSE_SENTENCE)
    entries = [
        {
            "path": OUTWARD_REL,
            "line_key": sweep.line_key(FALSE_SENTENCE),
            "class": "false-assertion-sent-history",
            "evidence": "sent 2026-09-10, left untouched as history",
        }
    ]
    exit_code = _run(root, _allowlist(tmp_path, entries))
    out = capsys.readouterr().out
    assert exit_code == 1
    assert "FLAGGED   [false-assertion-sent-history]" in out
    assert "false_python_ledgermind_sentences: 1" in out


def test_the_named_blind_spot_is_real_an_internal_offender_is_NOT_caught(tmp_path, capsys):
    """Documented limitation, demonstrated instead of asserted.

    The identical false sentence, written into an INTERNAL file, is cleared as a class.
    Anyone extending this instrument should start here: the fix is the outward-glob list.
    """
    root = _corpus(tmp_path, internal_text=FALSE_SENTENCE)
    exit_code = _run(root, _allowlist(tmp_path, []))
    out = capsys.readouterr().out
    assert exit_code == 0, "if this ever fails, the blind spot was closed - update the docstring"
    assert "matched_lines: 1" in out
    assert "cleared: 1" in out


def test_the_pattern_needs_the_two_terms_within_sixty_characters(tmp_path, capsys):
    """A sanity check on the frozen regex itself: distance matters, so the sweep is not
    a blunt 'mentions python anywhere' filter."""
    far_apart = "LedgerMind is a double-entry payments core written in Java 21 on Spring Boot with Postgres. Separately, Python is a language I am learning."
    root = _corpus(tmp_path, outward_text=far_apart)
    assert _run(root, _allowlist(tmp_path, [])) == 0
    assert "matched_lines: 0" in capsys.readouterr().out


def _find_rg_binary():
    found = shutil.which("rg")
    if found:
        return found
    for candidate in sorted(Path("C:/Users").glob("*/.vscode/extensions/*/bin/*/rg.exe")):
        return str(candidate)
    return None


def test_the_python_engine_agrees_with_a_real_ripgrep_binary(tmp_path):
    """The engine substitution, probed rather than assumed.

    rg is NOT on PATH on the build machine (inside a Claude Code bash session the name
    resolves to a shell function wrapping claude.exe), so the python engine is the
    default. Where a real rg binary can be found, the two must return the same matches.
    """
    binary = _find_rg_binary()
    if binary is None:
        pytest.skip("no standalone ripgrep binary on this machine; cross-check not run")
    root = _corpus(tmp_path, outward_text=FALSE_SENTENCE, internal_text=TRUE_SENTENCE)
    py_matches = {(p, n, sweep.normalise_line(t)) for p, n, t in sweep.scan_python(root, "meta/")}
    rg_matches = {
        (p, n, sweep.normalise_line(t)) for p, n, t in sweep.run_ripgrep(root, "meta/", binary)
    }
    assert py_matches == rg_matches
    assert len(py_matches) == 2


def test_a_missing_allowlist_fails_CLOSED_rather_than_reporting_zero(tmp_path):
    root = _corpus(tmp_path, outward_text=FALSE_SENTENCE)
    assert sweep.main(
        ["--corpus-root", str(root), "--scope", "meta/", "--allowlist", str(tmp_path / "nope.json")]
    ) == 2


def test_the_sent_history_exclusion_is_recorded_with_its_evidence():
    """Fix 1's actual deliverable: the Evolve line is on the record, with proof it was sent."""
    path = Path(__file__).resolve().parents[1] / "docs" / "evidence" / "honesty-sweep-allowlist.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = [
        e for e in data["entries"] if e["path"].endswith("_evolve-alfred-answer-final-2026-09-10.md")
    ]
    assert len(entries) == 1, "the Evolve sent-history exclusion is missing"
    entry = entries[0]
    assert entry["class"] == "false-assertion-sent-history"
    assert entry["class"] not in sweep.CLEARING_CLASSES, "a sent-history line must still count"
    assert "JOBHUNT-PROGRESS.md:674" in entry["evidence"]
    assert "NOT EDITED" in entry["note"]


def test_the_shipped_allowlist_only_uses_declared_classes():
    path = Path(__file__).resolve().parents[1] / "docs" / "evidence" / "honesty-sweep-allowlist.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    declared = set(data["classes"])
    used = {e["class"] for e in data["entries"]}
    assert used <= declared, "undeclared class in the allowlist: " + str(sorted(used - declared))
    assert set(sweep.CLEARING_CLASSES) <= declared
