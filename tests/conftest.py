from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest


@pytest.fixture
def corpus_root() -> Path:
    return Path(__file__).parents[1] / "corpus"


@pytest.fixture
def benchmarked_at() -> datetime:
    return datetime(2026, 8, 20, 12, 30, tzinfo=timezone.utc)


@pytest.fixture
def copied_corpus(corpus_root: Path, tmp_path: Path) -> Path:
    destination = tmp_path / "corpus"
    shutil.copytree(corpus_root, destination)
    return destination


def rewrite_digest(root: Path, case_id: str, artifact: str) -> None:
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    case = next(item for item in manifest["cases"] if item["case_id"] == case_id)
    artifact_path = root / case[artifact]
    case["sha256"][artifact] = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
