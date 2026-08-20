# Compatibility Policy

AgentProof Corpus v0.1 supports `agentproof-core`, `agentproof-policy`, and `agentproof-replay`
versions `>=0.1.0,<0.2.0`. Changing case semantics, expected benchmark values, taxonomy,
provenance policy, manifest schema, digest rules, or output ordering is a major release. Adding a
new sealed case or optional bounded report field is a minor release. Correcting a defect without an
intended evidence change is a patch release.
