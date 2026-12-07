"""The example ground truth scores the synthetic fixture corpus correctly (scripts/evaluate.py format)."""

import sys
from pathlib import Path

import yaml

from auditor.config import BASE, FIXTURES
from auditor.jobs import new_id, scan
from test_engine import corpus  # noqa: F401 - pytest fixture

sys.path.insert(0, str(BASE / "scripts"))
from evaluate import score  # noqa: E402


def test_example_ground_truth_passes_on_the_fixture_corpus(corpus):
    _, paths = corpus
    truth = yaml.safe_load((BASE / "tests" / "ground_truth" / "example.yaml").read_text())
    job = scan(paths, FIXTURES / "corpus", new_id(), 2, offline=True)
    result = score(job, truth, paths.evidence_key(create=False))
    failed = [row for row in result["rows"] if row["passed"] is False]
    assert not failed, failed
    assert {row["check"] for row in result["rows"]} >= {"must_find", "must_inspect", "must_not_flag", "target"}
