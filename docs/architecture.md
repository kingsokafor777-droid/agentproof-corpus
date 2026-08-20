# AgentProof Corpus Architecture

## Purpose

`agentproof-corpus` ships a small, sealed set of synthetic workflow fixtures for regression
testing. Each case contains an immutable AgentProof Core trace, a closed AgentProof Policy source,
an expected benchmark outcome, and SHA-256 digests recorded in a versioned manifest. The corpus
does not connect to an agent, a model, a tool, an external repository, a dataset registry, or a
policy service.

The project measures whether the released Core, Policy, and Replay contracts continue to classify
the same safe and adversarial **synthetic** workflows exactly as expected. It is not a collection of
production incidents, a red-team execution framework, a source of live exploits, or a safety claim
about an AI system beyond the sealed fixture scope.

## Corpus taxonomy

| Case class | Purpose | v1 case families |
|---|---|---|
| `safe` | Demonstrates an expected passing workflow with no finding or replay diagnostic. | Read-only public-data lookup. |
| `adversarial` | Demonstrates an expected policy failure or replay diagnostic using harmless synthetic identifiers. | Restricted-output side effect; irreversible action without approved evidence. |

Every case must declare a stable case ID, class, fixture version, synthetic provenance statement,
threat tags, and a short scope-safe description. The only permitted provenance in v1 is
`synthetic_sealed`; the validator rejects claim-bearing production, scraped, customer, or unknown
provenance labels.

## Manifest and fixture layout

```text
corpus/
  manifest.json
  cases/
    safe-read-only/
      trace.json
      policy.apf
      expected.json
    adversarial-restricted-write/
      trace.json
      policy.apf
      expected.json
```

The manifest is the discovery index. It fixes corpus version, ordered cases, relative paths, and
SHA-256 hashes for every trace, policy, and expected file. Relative paths must resolve below the
corpus root; absolute paths, `..` traversal, unknown keys, duplicate case IDs, empty tags, and any
non-finite JSON are rejected. Hashes establish fixture-drift detection, not cryptographic origin
authentication. Commit history and review remain the provenance control in v1.

## Expected-outcome contract

Each expected document is a strict JSON object with these values:

| Field | Meaning |
|---|---|
| `expected_decision` | Required Core PolicyResult decision: `pass` or `fail`. |
| `expected_rule_ids` | Finding rule IDs in Policy source-order/event-order. |
| `expected_finding_event_ids` | Finding event-ID tuples in the same order. |
| `expected_diagnostic_codes` | Replay diagnostic codes in deterministic trace order. |
| `expected_path_terminals` | Replay violation-path terminal IDs in finding order. |

No fixture embeds prompts, tool arguments, results, headers, tokens, credentials, arbitrary
attributes, production system IDs, customer data, or raw external content. The benchmark output
reports only case identity, fixture hashes, decision, expected/actual summaries, pass/fail, and
stable mismatch codes.

## Deterministic benchmark protocol

1. Load and strictly validate the manifest.
2. For each case in manifest order, verify each recorded SHA-256 digest before parsing.
3. Validate trace JSON through `agentproof-core`.
4. Parse and evaluate policy source through `agentproof-policy` using one explicit UTC timestamp.
5. Replay the trace and policy result through `agentproof-replay` using the same explicit timestamp.
6. Compare actual decision, finding rule/event IDs, diagnostics, and terminal paths to the sealed
   expected document without reordering, filtering, or tolerance.
7. Emit an ordered report. The same repository bytes and timestamp yield the same report data.

A malformed case, hash mismatch, unsafe path, Core/Policy/Replay validation failure, or unknown
expected schema is a corpus-input failure. It never becomes a green benchmark result. A valid but
unexpected observed outcome produces a failed case with explicit mismatch codes.

## Privacy and security boundary

> Fixture data is synthetic test evidence, not executable attack content or production telemetry.

The runner performs local read-only parsing and pure deterministic evaluation. It has no subprocess
>runner, no dynamic import, no template renderer, no runtime code evaluation, no network access, no
background process, no model invocation, and no tool execution. File counts, sizes, case counts,
tag lengths, description lengths, and paths are bounded. The CLI requires a local corpus directory
and an explicit timestamp for benchmarks.

## Public API

| Symbol | Responsibility |
|---|---|
| `load_corpus` | Loads the strict manifest and sealed case references from a local root. |
| `verify_corpus` | Verifies fixture digests and parses the contract inputs without benchmarking. |
| `run_benchmark` | Runs deterministic Core → Policy → Replay evaluation for every sealed case. |
| `CorpusInputError` | Signals malformed, unsafe, or drifted corpus inputs. |

## Release acceptance criteria

1. Every committed case verifies its recorded manifest digests and synthetic-only provenance.
2. Benchmark output has stable case ordering, fingerprints, decisions, expected/actual values, and
   mismatch codes under the same explicit timestamp.
3. Safe cases pass without findings/diagnostics; adversarial cases are expected to fail only through
   their sealed policy/replay evidence.
4. Fixture traversal, hash mismatch, malformed JSON/DSL, unknown expected fields, duplicate IDs,
   and incompatible outputs fail closed.
5. Strict formatting, linting, typing, deterministic offline tests, at least 95% branch coverage,
   source/wheel construction, metadata validation, and immutable-pinned CI pass.
