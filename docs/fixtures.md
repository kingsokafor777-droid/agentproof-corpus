# Fixture Policy

## Required case contents

Each manifest case must contain a Core trace, Policy DSL file, expected JSON object, SHA-256 digests,
stable case ID, safe/adversarial class, fixture version, `synthetic_sealed` provenance, one or more
stable threat tags, and a bounded description.

## Expected evidence

| Field | Comparison rule |
|---|---|
| `expected_decision` | Exact Core policy decision: `pass` or `fail`. |
| `expected_rule_ids` | Exact Policy finding rule IDs in emitted order. |
| `expected_finding_event_ids` | Exact tuple of Core event IDs for every finding. |
| `expected_diagnostic_codes` | Exact Replay diagnostic codes in trace order. |
| `expected_path_terminals` | Exact Replay terminal event IDs in finding order. |

Case files are not compressed, generated at runtime, fetched, templated, or included recursively.
Manifest paths must remain beneath the corpus directory. Changing any sealed artifact requires an
intentional digest update and a benchmark expectation review.
