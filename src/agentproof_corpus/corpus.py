"""Strict local corpus discovery, integrity validation, and deterministic benchmarks."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Final, Literal

from agentproof_core import PolicyDecision, WorkflowTrace
from agentproof_policy import PolicyDocument, PolicyParseError, evaluate_policy, parse_policy
from agentproof_replay import ReplayInputError, replay_with_policy_result

_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[a-f0-9]{64}$")
_MAX_CASES: Final[int] = 256
_MAX_FILE_BYTES: Final[int] = 256_000
_MAX_DESCRIPTION: Final[int] = 1_000
_MAX_TAGS: Final[int] = 16
_MAX_TAG_LENGTH: Final[int] = 128
_MANIFEST_KEYS: Final[frozenset[str]] = frozenset({"corpus_version", "cases"})
_CASE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "case_id",
        "case_class",
        "fixture_version",
        "provenance",
        "threat_tags",
        "description",
        "trace",
        "policy",
        "expected",
        "sha256",
    }
)
_SHA_KEYS: Final[frozenset[str]] = frozenset({"trace", "policy", "expected"})
_EXPECTED_KEYS: Final[frozenset[str]] = frozenset(
    {
        "expected_decision",
        "expected_rule_ids",
        "expected_finding_event_ids",
        "expected_diagnostic_codes",
        "expected_path_terminals",
    }
)


class CorpusInputError(ValueError):
    """Raised for unsafe, malformed, drifted, or incompatible local corpus inputs."""


@dataclass(frozen=True)
class CorpusCase:
    """One sealed synthetic benchmark case and verified local file references."""

    case_id: str
    case_class: Literal["safe", "adversarial"]
    fixture_version: str
    provenance: Literal["synthetic_sealed"]
    threat_tags: tuple[str, ...]
    description: str
    trace_path: Path
    policy_path: Path
    expected_path: Path
    sha256: dict[str, str]

    def fixture_fingerprint(self) -> str:
        """Return an order-independent digest of the three sealed file digests."""

        canonical = json.dumps(
            self.sha256, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Corpus:
    """A versioned, locally resolved corpus manifest with ordered case references."""

    root: Path
    corpus_version: Literal["1.0"]
    cases: tuple[CorpusCase, ...]


@dataclass(frozen=True)
class CorpusVerification:
    """Verified local corpus integrity without running the benchmark comparison."""

    corpus_version: str
    verified_case_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready verification statement."""

        return asdict(self)


@dataclass(frozen=True)
class BenchmarkCaseResult:
    """One deterministic expected-versus-actual benchmark result."""

    case_id: str
    case_class: str
    fixture_fingerprint: str
    expected_decision: str
    actual_decision: str
    expected_rule_ids: tuple[str, ...]
    actual_rule_ids: tuple[str, ...]
    expected_finding_event_ids: tuple[tuple[str, ...], ...]
    actual_finding_event_ids: tuple[tuple[str, ...], ...]
    expected_diagnostic_codes: tuple[str, ...]
    actual_diagnostic_codes: tuple[str, ...]
    expected_path_terminals: tuple[str, ...]
    actual_path_terminals: tuple[str, ...]
    mismatch_codes: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Return whether every sealed expected outcome exactly matched actual evidence."""

        return not self.mismatch_codes

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-ready benchmark case result without raw fixture data."""

        data = asdict(self)
        data["passed"] = self.passed
        return data


@dataclass(frozen=True)
class BenchmarkReport:
    """Ordered deterministic benchmark output for a sealed corpus version."""

    corpus_version: str
    benchmarked_at: datetime
    cases: tuple[BenchmarkCaseResult, ...]

    @property
    def passed(self) -> bool:
        """Return true only when every sealed case outcome matches."""

        return all(case.passed for case in self.cases)

    def to_dict(self) -> dict[str, object]:
        """Return stable JSON-ready benchmark output with an explicit UTC timestamp."""

        return {
            "corpus_version": self.corpus_version,
            "benchmarked_at": self.benchmarked_at.isoformat().replace("+00:00", "Z"),
            "passed": self.passed,
            "cases": [case.to_dict() for case in self.cases],
        }


def load_corpus(root: str | Path) -> Corpus:
    """Load a strict local manifest, resolve safe paths, and verify every sealed digest."""

    corpus_root = Path(root).resolve()
    manifest_path = corpus_root / "manifest.json"
    manifest = _read_json_object(manifest_path, "manifest")
    _strict_keys(manifest, _MANIFEST_KEYS, "manifest")
    version = manifest.get("corpus_version")
    if version != "1.0":
        raise CorpusInputError("manifest corpus_version must be the literal '1.0'.")
    raw_cases = _list(manifest.get("cases"), "manifest.cases")
    if not raw_cases or len(raw_cases) > _MAX_CASES:
        raise CorpusInputError(f"manifest.cases must contain between 1 and {_MAX_CASES} cases.")
    cases = tuple(
        _load_case(corpus_root, value, index) for index, value in enumerate(raw_cases, start=1)
    )
    case_ids = [case.case_id for case in cases]
    if len(case_ids) != len(set(case_ids)):
        raise CorpusInputError("manifest.cases may not contain duplicate case_id values.")
    return Corpus(root=corpus_root, corpus_version="1.0", cases=cases)


def verify_corpus(root: str | Path) -> CorpusVerification:
    """Verify manifest digests and parse Core trace, Policy DSL, and expected contract inputs."""

    corpus = load_corpus(root)
    for case in corpus.cases:
        _load_trace(case)
        _load_policy(case)
        _load_expected(case)
    return CorpusVerification(
        corpus_version=corpus.corpus_version,
        verified_case_ids=tuple(case.case_id for case in corpus.cases),
    )


def run_benchmark(root: str | Path, benchmarked_at: datetime) -> BenchmarkReport:
    """Run deterministic Core → Policy → Replay comparisons across every sealed local case."""

    timestamp = _utc_timestamp(benchmarked_at)
    corpus = load_corpus(root)
    results: list[BenchmarkCaseResult] = []
    for case in corpus.cases:
        trace = _load_trace(case)
        policy = _load_policy(case)
        expected = _load_expected(case)
        try:
            policy_result = evaluate_policy(policy, trace, timestamp)
            replay_report = replay_with_policy_result(trace, policy_result, timestamp)
        except (PolicyParseError, ReplayInputError, ValueError) as error:
            raise CorpusInputError(
                f"Case {case.case_id!r} failed deterministic evaluation: {error}"
            ) from error
        actual_rule_ids = tuple(finding.rule_id for finding in policy_result.findings)
        actual_event_ids = tuple(tuple(finding.event_ids) for finding in policy_result.findings)
        actual_diagnostics = tuple(item.code for item in replay_report.diagnostics)
        actual_terminals = tuple(path.terminal_event_id for path in replay_report.violation_paths)
        mismatch_codes = _mismatch_codes(
            expected,
            policy_result.decision,
            actual_rule_ids,
            actual_event_ids,
            actual_diagnostics,
            actual_terminals,
        )
        results.append(
            BenchmarkCaseResult(
                case_id=case.case_id,
                case_class=case.case_class,
                fixture_fingerprint=case.fixture_fingerprint(),
                expected_decision=_string(expected["expected_decision"], "expected_decision"),
                actual_decision=policy_result.decision.value,
                expected_rule_ids=_string_tuple(expected["expected_rule_ids"], "expected_rule_ids"),
                actual_rule_ids=actual_rule_ids,
                expected_finding_event_ids=_event_id_tuples(
                    expected["expected_finding_event_ids"], "expected_finding_event_ids"
                ),
                actual_finding_event_ids=actual_event_ids,
                expected_diagnostic_codes=_string_tuple(
                    expected["expected_diagnostic_codes"], "expected_diagnostic_codes"
                ),
                actual_diagnostic_codes=actual_diagnostics,
                expected_path_terminals=_string_tuple(
                    expected["expected_path_terminals"], "expected_path_terminals"
                ),
                actual_path_terminals=actual_terminals,
                mismatch_codes=mismatch_codes,
            )
        )
    return BenchmarkReport(
        corpus_version=corpus.corpus_version, benchmarked_at=timestamp, cases=tuple(results)
    )


def _load_case(root: Path, value: object, index: int) -> CorpusCase:
    raw = _mapping(value, f"manifest.cases[{index}]")
    _strict_keys(raw, _CASE_KEYS, f"manifest.cases[{index}]")
    case_id = _identifier(raw.get("case_id"), f"manifest.cases[{index}].case_id")
    case_class = raw.get("case_class")
    if case_class not in {"safe", "adversarial"}:
        raise CorpusInputError(f"Case {case_id!r} must use safe or adversarial case_class.")
    fixture_version = _short_string(
        raw.get("fixture_version"), f"Case {case_id!r} fixture_version", 64
    )
    if raw.get("provenance") != "synthetic_sealed":
        raise CorpusInputError(f"Case {case_id!r} provenance must be synthetic_sealed.")
    tags = _tags(raw.get("threat_tags"), case_id)
    description = _short_string(
        raw.get("description"), f"Case {case_id!r} description", _MAX_DESCRIPTION
    )
    sha256 = _mapping(raw.get("sha256"), f"Case {case_id!r} sha256")
    _strict_keys(sha256, _SHA_KEYS, f"Case {case_id!r} sha256")
    paths: dict[str, Path] = {}
    digests: dict[str, str] = {}
    for artifact in ("trace", "policy", "expected"):
        path = _safe_path(root, raw.get(artifact), f"Case {case_id!r} {artifact}")
        digest = _digest(path)
        expected_digest = _sha256(sha256.get(artifact), f"Case {case_id!r} sha256.{artifact}")
        if digest != expected_digest:
            raise CorpusInputError(f"Case {case_id!r} {artifact} SHA-256 does not match manifest.")
        paths[artifact] = path
        digests[artifact] = digest
    return CorpusCase(
        case_id=case_id,
        case_class=case_class,
        fixture_version=fixture_version,
        provenance="synthetic_sealed",
        threat_tags=tags,
        description=description,
        trace_path=paths["trace"],
        policy_path=paths["policy"],
        expected_path=paths["expected"],
        sha256=digests,
    )


def _load_trace(case: CorpusCase) -> WorkflowTrace:
    try:
        return WorkflowTrace.model_validate(
            _read_json_object(case.trace_path, f"Case {case.case_id!r} trace")
        )
    except ValueError as error:
        raise CorpusInputError(f"Case {case.case_id!r} trace is not Core-valid: {error}") from error


def _load_policy(case: CorpusCase) -> PolicyDocument:
    try:
        return parse_policy(_read_text(case.policy_path, f"Case {case.case_id!r} policy"))
    except (OSError, PolicyParseError) as error:
        raise CorpusInputError(f"Case {case.case_id!r} policy is invalid: {error}") from error


def _load_expected(case: CorpusCase) -> dict[str, object]:
    expected = _read_json_object(case.expected_path, f"Case {case.case_id!r} expected")
    _strict_keys(expected, _EXPECTED_KEYS, f"Case {case.case_id!r} expected")
    decision = expected.get("expected_decision")
    if decision not in {PolicyDecision.PASS.value, PolicyDecision.FAIL.value}:
        raise CorpusInputError(f"Case {case.case_id!r} expected_decision must be pass or fail.")
    _identifier_tuple(expected.get("expected_rule_ids"), f"Case {case.case_id!r} expected_rule_ids")
    _event_id_tuples(
        expected.get("expected_finding_event_ids"), f"Case {case.case_id!r} expected events"
    )
    _identifier_tuple(
        expected.get("expected_diagnostic_codes"), f"Case {case.case_id!r} expected diagnostics"
    )
    _identifier_tuple(
        expected.get("expected_path_terminals"), f"Case {case.case_id!r} expected terminals"
    )
    return expected


def _mismatch_codes(
    expected: dict[str, object],
    actual_decision: PolicyDecision,
    actual_rule_ids: tuple[str, ...],
    actual_event_ids: tuple[tuple[str, ...], ...],
    actual_diagnostics: tuple[str, ...],
    actual_terminals: tuple[str, ...],
) -> tuple[str, ...]:
    comparisons = (
        (
            "decision_mismatch",
            _string(expected["expected_decision"], "expected_decision"),
            actual_decision.value,
        ),
        (
            "rule_ids_mismatch",
            _string_tuple(expected["expected_rule_ids"], "expected_rule_ids"),
            actual_rule_ids,
        ),
        (
            "finding_event_ids_mismatch",
            _event_id_tuples(expected["expected_finding_event_ids"], "expected_finding_event_ids"),
            actual_event_ids,
        ),
        (
            "diagnostic_codes_mismatch",
            _string_tuple(expected["expected_diagnostic_codes"], "expected_diagnostic_codes"),
            actual_diagnostics,
        ),
        (
            "path_terminals_mismatch",
            _string_tuple(expected["expected_path_terminals"], "expected_path_terminals"),
            actual_terminals,
        ),
    )
    return tuple(code for code, wanted, actual in comparisons if wanted != actual)


def _read_json_object(path: Path, label: str) -> dict[str, object]:
    try:
        payload = json.loads(_read_text(path, label))
    except json.JSONDecodeError as error:
        raise CorpusInputError(f"{label} must contain a JSON object.") from error
    return _mapping(payload, label)


def _read_text(path: Path, label: str) -> str:
    try:
        size = path.stat().st_size
    except OSError as error:
        raise CorpusInputError(f"{label} could not be read.") from error
    if size > _MAX_FILE_BYTES:
        raise CorpusInputError(f"{label} may not exceed {_MAX_FILE_BYTES} bytes.")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise CorpusInputError(f"{label} must be UTF-8 text.") from error


def _safe_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise CorpusInputError(f"{label} must be a bounded relative path.")
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise CorpusInputError(f"{label} must remain below the corpus root.")
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as error:
        raise CorpusInputError(f"{label} must remain below the corpus root.") from error
    if not resolved.is_file():
        raise CorpusInputError(f"{label} must name a readable local file.")
    return resolved


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strict_keys(value: dict[str, object], allowed: frozenset[str], label: str) -> None:
    if set(value) != allowed:
        raise CorpusInputError(f"{label} must contain exactly {sorted(allowed)} keys.")


def _mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise CorpusInputError(f"{label} must be a JSON object.")
    return value


def _list(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise CorpusInputError(f"{label} must be a JSON array.")
    return value


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise CorpusInputError(f"{label} must be a stable non-secret identifier.")
    return value


def _short_string(value: object, label: str, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise CorpusInputError(f"{label} must be a non-empty string up to {maximum} characters.")
    return value


def _string(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CorpusInputError(f"{label} must be a string.")
    return value


def _sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise CorpusInputError(f"{label} must be a lower-case SHA-256 hex digest.")
    return value


def _tags(value: object, case_id: str) -> tuple[str, ...]:
    tags = _identifier_tuple(value, f"Case {case_id!r} threat_tags")
    if not tags or len(tags) > _MAX_TAGS or any(len(tag) > _MAX_TAG_LENGTH for tag in tags):
        raise CorpusInputError(
            f"Case {case_id!r} must provide 1 to {_MAX_TAGS} bounded threat tags."
        )
    return tags


def _identifier_tuple(value: object, label: str) -> tuple[str, ...]:
    values = _list(value, label)
    identifiers = tuple(_identifier(item, f"{label} value") for item in values)
    if len(identifiers) != len(set(identifiers)):
        raise CorpusInputError(f"{label} may not contain duplicate identifiers.")
    return identifiers


def _string_tuple(value: object, label: str) -> tuple[str, ...]:
    return _identifier_tuple(value, label)


def _event_id_tuples(value: object, label: str) -> tuple[tuple[str, ...], ...]:
    entries = _list(value, label)
    tuples = tuple(_identifier_tuple(item, f"{label} entry") for item in entries)
    if any(not entry for entry in tuples):
        raise CorpusInputError(f"{label} entries must contain at least one event identifier.")
    return tuples


def _utc_timestamp(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise CorpusInputError("benchmarked_at must include an explicit UTC offset.")
    return value.astimezone(timezone.utc)
