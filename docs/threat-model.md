# Threat Model

| Threat | Control |
|---|---|
| Fixture drift or substitution | Strict manifest digests verified before parsing or benchmarking. |
| Path traversal or arbitrary file loading | Local relative paths only; absolute and parent traversal are rejected. |
| Production-data contamination | `synthetic_sealed` is mandatory; fixtures exclude raw prompts, results, credentials, and customer data. |
| Benchmark self-deception | Exact decision, finding, diagnostic, and path-terminal comparisons; no tolerance or reordering. |
| Dynamic execution | No subprocesses, dynamic imports, external references, models, tools, or network clients. |
| Resource exhaustion | Case/file/path/tag/description bounds and simple in-memory local processing. |

The corpus can demonstrate only that pinned AgentProof contracts classify the sealed synthetic cases
as expected. It cannot measure a live agent’s security, prove generalization, or replace a security
assessment.
