from __future__ import annotations

import json
from datetime import datetime

import pytest

from agentproof_corpus import CorpusInputError, load_corpus, run_benchmark, verify_corpus
from conftest import rewrite_digest


def test_rejects_drifted_fixture_and_unsafe_manifest_path(copied_corpus, benchmarked_at) -> None:
    trace_path = copied_corpus / "cases" / "safe-read-only" / "trace.json"
    trace_path.write_text(trace_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(CorpusInputError, match="SHA-256 does not match"):
        load_corpus(copied_corpus)

    manifest_path = copied_corpus / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["cases"][0]["trace"] = "../outside.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(CorpusInputError, match="remain below"):
        load_corpus(copied_corpus)


def test_rejects_unknown_expected_contract_and_non_synthetic_provenance(copied_corpus) -> None:
    expected_path = copied_corpus / "cases" / "safe-read-only" / "expected.json"
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    expected["unexpected"] = True
    expected_path.write_text(json.dumps(expected), encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "expected")
    with pytest.raises(CorpusInputError, match="exactly"):
        verify_corpus(copied_corpus)

    manifest_path = copied_corpus / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["cases"][0]["provenance"] = "production"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(CorpusInputError, match="synthetic_sealed"):
        load_corpus(copied_corpus)


def test_rejects_naive_benchmark_time_and_duplicate_case_ids(copied_corpus) -> None:
    with pytest.raises(CorpusInputError, match="explicit UTC offset"):
        run_benchmark(copied_corpus, datetime(2026, 8, 20))

    manifest_path = copied_corpus / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["cases"][1]["case_id"] = manifest["cases"][0]["case_id"]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(CorpusInputError, match="duplicate case_id"):
        load_corpus(copied_corpus)
