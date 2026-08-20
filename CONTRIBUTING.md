# Contributing to AgentProof Corpus

Every new fixture must be synthetic, scope-safe, locally sealed, versioned, and documented. Never
add production traces, customer data, credentials, real tool arguments/results, prompts, endpoint
data, exploit instructions, harmful execution code, downloadable external data, or claims that a
fixture represents a production incident.

Each change requires a manifest digest update, exact expected evidence, a deterministic contract
test, taxonomy/provenance review, and compatibility classification. Do not add remote registries,
automatic corpus downloads, dynamic code, model calls, tool execution, or network access.
