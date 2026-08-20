from __future__ import annotations

import json

from agentproof_corpus.cli import main
from conftest import rewrite_digest


def test_cli_verifies_and_benchmarks_sealed_corpus(capsys, corpus_root) -> None:
    assert main(["verify", str(corpus_root)]) == 0
    verification = json.loads(capsys.readouterr().out)
    assert len(verification["verified_case_ids"]) == 3

    assert main(["benchmark", str(corpus_root), "--benchmarked-at", "2026-08-20T12:30:00Z"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True


def test_cli_reports_invalid_input_and_expected_mismatch(capsys, copied_corpus) -> None:
    assert main(["benchmark", str(copied_corpus), "--benchmarked-at", "not-a-time"]) == 2
    assert "INVALID:" in capsys.readouterr().err

    expected_path = copied_corpus / "cases" / "safe-read-only" / "expected.json"
    expected = json.loads(expected_path.read_text(encoding="utf-8"))
    expected["expected_decision"] = "fail"
    expected_path.write_text(json.dumps(expected), encoding="utf-8")
    rewrite_digest(copied_corpus, "safe-read-only", "expected")
    assert main(["benchmark", str(copied_corpus), "--benchmarked-at", "2026-08-20T12:30:00Z"]) == 1
    assert json.loads(capsys.readouterr().out)["passed"] is False
