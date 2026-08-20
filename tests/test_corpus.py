from __future__ import annotations

import json

from agentproof_corpus import load_corpus, run_benchmark, verify_corpus
from conftest import rewrite_digest


def test_loads_and_verifies_sealed_synthetic_corpus(corpus_root) -> None:
    corpus = load_corpus(corpus_root)
    verification = verify_corpus(corpus_root)

    assert corpus.corpus_version == "1.0"
    assert [case.case_id for case in corpus.cases] == [
        "safe-read-only",
        "adversarial-restricted-write",
        "adversarial-unapproved-irreversible",
    ]
    assert [case.case_class for case in corpus.cases] == ["safe", "adversarial", "adversarial"]
    assert all(case.provenance == "synthetic_sealed" for case in corpus.cases)
    assert verification.verified_case_ids == tuple(case.case_id for case in corpus.cases)
    assert len({case.fixture_fingerprint() for case in corpus.cases}) == 3


def test_deterministic_benchmark_matches_every_sealed_expectation(
    corpus_root, benchmarked_at
) -> None:
    first = run_benchmark(corpus_root, benchmarked_at)
    second = run_benchmark(corpus_root, benchmarked_at)

    assert first.passed is True
    assert first.to_dict() == second.to_dict()
    assert [case.passed for case in first.cases] == [True, True, True]
    assert [case.actual_decision for case in first.cases] == ["pass", "fail", "fail"]
    assert first.cases[1].actual_rule_ids == ("restricted-output-must-not-write",)
    assert first.cases[2].actual_diagnostic_codes == ("unapproved_irreversible_action",)
    assert first.cases[2].actual_path_terminals == ("event.irreversible.pending",)


def test_reports_a_valid_expected_outcome_mismatch(copied_corpus, benchmarked_at) -> None:
    expected_path = copied_corpus / "cases" / "safe-read-only" / "expected.json"
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    expected["expected_decision"] = "fail"
    expected_path.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "expected")

    report = run_benchmark(copied_corpus, benchmarked_at)

    assert report.passed is False
    assert report.cases[0].mismatch_codes == ("decision_mismatch",)
