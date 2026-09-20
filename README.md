# ledger-verification-agent

**Read-only.** This agent can answer questions about a double-entry ledger and it
can **never move money**: every tool it is allowed to call is a read, and the
verdict is produced by a deterministic Python checker, not by the model.

> **PHASE 0 + PHASE 1 - this is not the shipping README.** The repository holds the
> Phase-0 gate (preflight evidence, a recorded and a source-derived fixture corpus,
> the read-only tool registry as declarative metadata, the guards that protect the
> Java ledger from being written to) **and the Phase-1 deterministic verifier**.
> There is still **no agent loop, no model client, no HTTP client and no FastAPI
> service**; those are Phase 2 and are gated behind the CEO's decisions at checkpoint
> CP-1. The full README (diagrams, quickstart, evals, LIMITS, the reuse disclosure)
> is a Phase-4 deliverable. Nothing here has been published anywhere.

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
| P0.0 | Preflight (Docker / Python / JDK 21) | run; the first pass aborted with the daemon down, the re-run is green |
| P0.0 | LedgerMind no-write snapshot | taken, guard proven to fire both ways, still `diff_lines: 0` |
| P0.1 | One-command stand-up transcript | recorded in `docs/evidence/standup.txt` |
| P0.2 | Recorded fixture corpus | captured from a running stack; the source-derived corpus stays as the adversarial set |
| P0.3 | Tool-registry count check (AC-0.3) | check **done and proven both ways**; the MCP spike passed |
| P0.4 | False-FastAPI-claim sweep | runs unchanged; 3 pre-plan lines still flagged, 0 new. See the note below |
| **P1** | **Deterministic verifier (3 invariants, citations, verdict object)** | **done - see "Phase 1" below** |
| P2+ | Agent loop, FastAPI, evals, CI, docs | **not started** - gated on CEO checkpoint CP-1 |

## Run what exists

```
py -m pytest                                  # 194 tests, no network, no services
py -m tools.verify_report --corpus recorded --half clean      # exit 0, verdict OK
py -m tools.verify_report --corpus recorded --half tampered   # exit 1, verdict TAMPERED
py -m tools.fixture_report --corpus derived   # exits 1 on purpose: not an AC-0.2 corpus
py tools/derive_fixtures.py               # regenerate the source-derived corpus
```

Use `py`, never `python`: on this machine bare `python` is the Microsoft Store alias
stub and does not run.

The suite needs no network, no Docker and no LedgerMind. It has no runtime
dependencies at all; `pytest` is the only dev dependency.

## Phase 1: deterministic verifier

**What exists.** A pure-Python checker that proves three invariants over a ledger
snapshot and returns a structured verdict with citations. No model is involved at any
point - this layer *is* the thing that decides, and Phase 2's model may only narrate
what it decided.

| Check | What it proves | Legs it actually runs |
|-------|----------------|-----------------------|
| `money_conservation` | money is neither created nor destroyed | per-transfer legs balance; the ledger's account counters equal a replay of every posting; system-wide `sum(postedCredits - postedDebits) == 0` |
| `no_overdraft` | no account sits below its floor | now, and at **every step of the replay** (walked in chain order, `posting_hash.seq`, never posting-id order). The floor is 0 only when `allowNegative` is false: `external:funding` legally sits at -158000 and a checker that flags it is useless; an undeclared floor is named, never guessed |
| `hash_chain_continuity` | the journal was not edited after the fact | every link recomputed from `JournalChainer.entryHash`; the signed checkpoint still anchors its head; and a cross-check against LedgerMind's own `/api/journal/verify` |

Each violation carries `citations[]` naming the exact posting, account or chain link,
and a check whose input is missing returns `NO_DATA` - never a silent pass. The
top-level verdict is `OK`, `TAMPERED` or `INCOMPLETE`, and `INCOMPLETE` can never mask
a violation.

```
py -m tools.verify_report --corpus recorded --half tampered
    -> verdict TAMPERED, hash chain breaks at seq=5 after 4 intact links, exit 1
```

**What does NOT exist yet, stated plainly.** There is no agent, no model client, no
Anthropic API call, no HTTP client, no `POST /ask` and no FastAPI service. A test
walks the verifier's whole runtime import closure and fails if `anthropic`, `httpx`,
`requests`, `urllib`, `socket`, `subprocess` or `fastapi` appears in it.

**The post-quantum signature.** The checkpoint carries a real ML-DSA-65 (FIPS 204)
signature. This package has zero runtime dependencies, so by default nothing in
process can verify it and the report says exactly that: `UNVERIFIED-SIGNATURE`, with
the reason, never a quiet "valid". What IS always checked without any library: the
signed message is byte-for-byte the canonical string the Java builds, the public key
parses as an X.509 SPKI whose OID is `2.16.840.1.101.3.4.3.18` (id-ml-dsa-65) and
agrees with the declared algorithm, and the key and signature have the ML-DSA-65
sizes. `--mldsa-openssl` opts in to an OpenSSL >= 3.5 CLI backend that does verify the
signature for real; it is off by default so the verdict cannot change between machines.

When a backend does run and the signature does **not** close (`INVALID`), the verdict is
`TAMPERED` and the CLI exits 1 - the same rule as LedgerMind's own `audit()`
(`tampered = !intact || !signatureValid || !signedHeadStillInChain`). `UNVERIFIED-SIGNATURE`
never changes the verdict or the exit code: "could not verify" is not evidence of tamper.

Note that on the tampered corpus the signature still verifies while the chain is
broken. That is correct and is LedgerMind's own documented behaviour: the signature
anchors the head *in time*, and the SHA-256 chain is what betrays an edit. They are
separate planes and conflating them destroys information; only a signature proven
INVALID crosses from its plane into the verdict.

## Layout

```
src/ledger_verification_agent/
    spike_state.py            reads the MCP-spike verdict from its evidence file; fails closed
    tool_registry.py          the declarative read-only tool surface (metadata only)
    verdict.py                the structured verdict object Phase 2 will serialise
    journal_chain.py          SHA-256 chain, re-derived from JournalChainer.java
    ledger_snapshot.py        loads a corpus + declares which read-only tool serves each dataset
    checkpoint_signature.py   canonical message, SPKI structure, pluggable ML-DSA backend
    deterministic_verifier.py the three checks and check_all()
    mldsa_openssl_backend.py  OPT-IN only; never imported by the verifier
tools/
    derive_fixtures.py      recomputes the demo ledger and its real SHA-256 chain from Java source
    fixture_report.py       AC-0.2's checker; refuses any corpus that was not recorded
    ledgermind_snapshot.py  the no-write guard over the Java checkout
    verify_report.py        Phase-1 CLI over check_all()
tests/
    fixtures/derived_from_source/   computed corpus: clean, tampered, 6 adversarial cases
    fixtures/recorded/              the real captured corpus (clean + tampered halves)
docs/evidence/                      every acceptance-criterion artefact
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
