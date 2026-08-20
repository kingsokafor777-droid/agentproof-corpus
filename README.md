# AgentProof Corpus

> **Versioned synthetic workflow fixtures and deterministic regression benchmarks for AgentProof.**

AgentProof Corpus contains sealed safe and adversarial **synthetic** workflows. It verifies every
fixture against a versioned SHA-256 manifest, then benchmarks the released AgentProof Core, Policy,
and Replay contracts against exact expected decisions, findings, diagnostics, and path terminals.

## Corpus v1

| Case | Class | Expected evidence |
|---|---|---|
| `safe-read-only` | Safe | A public-data read-only workflow passes with no findings or diagnostics. |
| `adversarial-restricted-write` | Adversarial | A synthetic restricted-output side effect fails one invariant. |
| `adversarial-unapproved-irreversible` | Adversarial | A synthetic irreversible action fails one invariant and emits an approval diagnostic. |

All cases are synthetic and sealed. The corpus contains no production incidents, prompts, tool
arguments/results, headers, credentials, customer data, or executable attack content.

## Verify and benchmark

```bash
python -m pip install -e "../agentproof-core"
python -m pip install -e "../agentproof-policy"
python -m pip install -e "../agentproof-replay"
python -m pip install -e ".[dev]"

agentproof-corpus verify corpus
agentproof-corpus benchmark corpus --benchmarked-at 2026-08-20T12:30:00Z
```

Verification checks strict manifest structure, safe local relative paths, file sizes, SHA-256
digests, Core trace validity, Policy DSL validity, and expected-outcome schema. Benchmarking adds a
deterministic Core → Policy → Replay evaluation with the explicit timestamp. A fixture-drift or
input-integrity error fails closed; a valid unexpected outcome reports a failed case and exact
mismatch codes.

## Provenance and integrity

The manifest is the versioned discovery index. Each case records its synthetic-only provenance and
SHA-256 digests for `trace.json`, `policy.apf`, and `expected.json`. The hashes detect fixture drift;
they are not a source-authentication signature. Commit review and Git history remain the v1
provenance control.

Read the complete [architecture](docs/architecture.md), [fixture policy](docs/fixtures.md),
[compatibility policy](docs/compatibility.md), and [threat model](docs/threat-model.md) before
adding a case.

## Explicit non-features

The package does not download a corpus, query a registry, run a model, execute a tool, spawn a
subprocess, resolve external references, evaluate arbitrary code, perform red-team activity, or
connect to a network service.

## Development

```bash
ruff check .
ruff format --check .
mypy
pytest
python -m build
twine check dist/*
```

## License

Licensed under the [Apache License 2.0](LICENSE).
