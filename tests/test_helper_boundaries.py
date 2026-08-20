from __future__ import annotations

import json
from pathlib import Path

import pytest

import agentproof_corpus.corpus as corpus_module
from agentproof_corpus import CorpusInputError, load_corpus, verify_corpus
from conftest import rewrite_digest


@pytest.mark.parametrize(
    ("function", "value", "label", "match"),
    [
        (corpus_module._mapping, [], "mapping", "JSON object"),
        (corpus_module._list, {}, "list", "JSON array"),
        (corpus_module._identifier, "not valid", "identifier", "stable non-secret"),
        (corpus_module._short_string, "", "text", "non-empty string"),
        (corpus_module._string, 1, "text", "must be a string"),
        (corpus_module._sha256, "abc", "digest", "SHA-256"),
        (corpus_module._identifier_tuple, ["duplicate", "duplicate"], "items", "duplicate"),
        (corpus_module._event_id_tuples, [[]], "events", "at least one"),
    ],
)
def test_strict_helper_boundaries_fail_closed(function, value, label: str, match: str) -> None:
    with pytest.raises(CorpusInputError, match=match):
        if function is corpus_module._short_string:
            function(value, label, 4)
        else:
            function(value, label)


def test_local_file_helpers_reject_invalid_json_encoding_and_paths(tmp_path: Path) -> None:
    invalid_json = tmp_path / "invalid.json"
    invalid_json.write_text("[", encoding="utf-8")
    with pytest.raises(CorpusInputError, match="JSON object"):
        corpus_module._read_json_object(invalid_json, "invalid")

    invalid_encoding = tmp_path / "invalid.txt"
    invalid_encoding.write_bytes(b"\xff")
    with pytest.raises(CorpusInputError, match="UTF-8"):
        corpus_module._read_text(invalid_encoding, "encoding")

    with pytest.raises(CorpusInputError, match="bounded relative path"):
        corpus_module._safe_path(tmp_path, 1, "path")
    with pytest.raises(CorpusInputError, match="remain below"):
        corpus_module._safe_path(tmp_path, "/tmp/absolute", "path")
    with pytest.raises(CorpusInputError, match="readable local file"):
        corpus_module._safe_path(tmp_path, "missing.json", "path")


def test_rejects_invalid_manifest_case_metadata(copied_corpus) -> None:
    manifest_path = copied_corpus / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["corpus_version"] = "2.0"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(CorpusInputError, match="corpus_version"):
        load_corpus(copied_corpus)

    manifest["corpus_version"] = "1.0"
    manifest["cases"][0]["case_class"] = "unknown"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(CorpusInputError, match="safe or adversarial"):
        load_corpus(copied_corpus)

    manifest["cases"][0]["case_class"] = "safe"
    manifest["cases"][0]["threat_tags"] = []
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(CorpusInputError, match="threat tags"):
        load_corpus(copied_corpus)


def test_verify_rejects_invalid_trace_policy_and_expected_contracts(copied_corpus) -> None:
    trace_path = copied_corpus / "cases" / "safe-read-only" / "trace.json"
    trace_path.write_text(json.dumps({"unexpected": True}), encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "trace")
    with pytest.raises(CorpusInputError, match="trace is not Core-valid"):
        verify_corpus(copied_corpus)

    restored = Path(__file__).parents[1] / "corpus" / "cases" / "safe-read-only" / "trace.json"
    trace_path.write_text(restored.read_text(encoding="utf-8"), encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "trace")
    policy_path = copied_corpus / "cases" / "safe-read-only" / "policy.apf"
    policy_path.write_text("policy invalid version 1.0", encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "policy")
    with pytest.raises(CorpusInputError, match="policy is invalid"):
        verify_corpus(copied_corpus)

    source_policy = Path(__file__).parents[1] / "corpus" / "cases" / "safe-read-only" / "policy.apf"
    policy_path.write_text(source_policy.read_text(encoding="utf-8"), encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "policy")
    expected_path = copied_corpus / "cases" / "safe-read-only" / "expected.json"
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    expected["expected_decision"] = "error"
    expected_path.write_text(json.dumps(expected), encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "expected")
    with pytest.raises(CorpusInputError, match="pass or fail"):
        verify_corpus(copied_corpus)


def test_benchmark_wraps_internal_contract_evaluation_failure(
    monkeypatch, corpus_root, benchmarked_at
) -> None:
    def fail(*_args: object, **_kwargs: object) -> object:
        raise ValueError("sealed evaluator fault")

    monkeypatch.setattr(corpus_module, "evaluate_policy", fail)
    with pytest.raises(CorpusInputError, match="failed deterministic evaluation"):
        corpus_module.run_benchmark(corpus_root, benchmarked_at)
