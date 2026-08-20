"""Local-only CLI for AgentProof Corpus verification and deterministic benchmarks."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import cast

from agentproof_corpus.corpus import CorpusInputError, run_benchmark, verify_corpus


def _timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _verify(args: argparse.Namespace) -> int:
    try:
        result = verify_corpus(args.root)
    except (CorpusInputError, ValueError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0


def _benchmark(args: argparse.Namespace) -> int:
    try:
        report = run_benchmark(args.root, _timestamp(args.benchmarked_at))
    except (CorpusInputError, ValueError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    """Build local-only corpus commands without remote registries or execution hooks."""

    parser = argparse.ArgumentParser(prog="agentproof-corpus")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(
        "verify", help="Verify local sealed corpus integrity and contracts."
    )
    verify.add_argument("root", help="Local corpus root containing manifest.json.")
    verify.set_defaults(handler=_verify)
    benchmark = commands.add_parser("benchmark", help="Run deterministic local corpus benchmarks.")
    benchmark.add_argument("root", help="Local corpus root containing manifest.json.")
    benchmark.add_argument(
        "--benchmarked-at", required=True, help="Explicit ISO-8601 benchmark timestamp."
    )
    benchmark.set_defaults(handler=_benchmark)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run local corpus verification or benchmark command and return a status code."""

    args = build_parser().parse_args(argv)
    handler = cast(Callable[[argparse.Namespace], int], args.handler)
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
