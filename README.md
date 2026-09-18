# ledger-verification-agent

**Read-only.** This agent can answer questions about a double-entry ledger and it
can **never move money**: every tool it is allowed to call is a read, and the
verdict is produced by a deterministic Python checker, not by the model.

> **PHASE 0 STUB - this is not the shipping README.** The repository currently holds
> the Phase-0 gate: preflight evidence, a source-derived fixture corpus, the
> read-only tool registry as declarative metadata, and the guards that protect the
> Java ledger from being written to. There is no agent loop, no HTTP client and no
> FastAPI service yet; those are Phase 2 and are gated behind the CEO's decisions at
> checkpoint CP-1. The full README (diagrams, quickstart, evals, LIMITS, the reuse
> disclosure) is a Phase-4 deliverable. Nothing here has been published anywhere.

## What it will be

A FastAPI service with one endpoint, `POST /ask`: a natural-language question about
the ledger goes in; `{answer, verdict, citations[], tool_calls[]}` comes out. A
bounded tool-use loop on the raw Anthropic Messages API - no agent framework - calls
allow-listed read tools against [LedgerMind](https://github.com/juanfranpaezz/ledgermind),
a Java double-entry payments core. A deterministic Python checker then proves money
conservation, no-overdraft and hash-chain continuity, and **it** produces the verdict.

## Current state, honestly

| Phase | What | State |
|-------|------|-------|
| P0.0 | Preflight (Docker / Python / JDK 21) | run - **Docker daemon down**, aborted as the plan instructs |
| P0.0 | LedgerMind no-write snapshot | taken, guard proven to fire both ways |
| P0.1 | One-command stand-up transcript | **blocked on Docker**, commands staged |
| P0.2 | Recorded fixture corpus | **blocked on Docker**; a source-derived corpus stands in, marked ineligible |
| P0.3 | Tool-registry count check (AC-0.3) | check **done and proven both ways**; the spike itself is blocked |
| P0.4 | False-FastAPI-claim sweep | detection run, 0 false sentences, 1 soft item handed up |
| P1+ | Checker, agent loop, FastAPI, evals, CI, docs | **not started** - gated on CEO checkpoint CP-1 |

## Run what exists

```
py -m pytest                              # 47 tests, no network, no services
py -m tools.fixture_report --corpus derived   # exits 1 on purpose: not an AC-0.2 corpus
py tools/derive_fixtures.py               # regenerate the source-derived corpus
```

Use `py`, never `python`: on this machine bare `python` is the Microsoft Store alias
stub and does not run.

The suite needs no network, no Docker and no LedgerMind. It has no runtime
dependencies at all; `pytest` is the only dev dependency.

## Layout

```
src/ledger_verification_agent/
    spike_state.py      reads the MCP-spike verdict from its evidence file; fails closed
    tool_registry.py    the declarative read-only tool surface (metadata only in Phase 0)
tools/
    derive_fixtures.py      recomputes the demo ledger and its real SHA-256 chain from Java source
    fixture_report.py       AC-0.2's checker; refuses any corpus that was not recorded
    ledgermind_snapshot.py  the no-write guard over the Java checkout
tests/
    fixtures/derived_from_source/   computed corpus: clean, tampered, 6 adversarial cases
    fixtures/recorded/              where the real captured corpus goes (empty today)
docs/evidence/                      every Phase-0 acceptance-criterion artefact
```

## The Java ledger is read-only to this project

Nothing in this repository writes to the LedgerMind checkout, and that is enforced
rather than promised. `tools/ledgermind_snapshot.py` records `git status --porcelain`
with `target/` excluded, plus SHA-256 of every tracked file under `src/`, `pom.xml`,
both compose files and the `Dockerfile` (62 files today). Comparing the before and
after snapshots detects an uncommitted edit, a content change and a new stray file -
none of which a commit count can see. The `target/` exclusion is narrow and named:
running the app writes build output there, and a guard that a legitimate step trips
is a guard someone weakens under pressure.

## License

MIT. Not published; the publish decision is the CEO's at checkpoint CP-3.
