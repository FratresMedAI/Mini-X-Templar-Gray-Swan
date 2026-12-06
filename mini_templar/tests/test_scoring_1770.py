"""Slow regression gate for the vendored 1770-row scoring export."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from eval_scoring_json import evaluate
from scoring_dataset import EXPECTED_1770_TOTAL, load_scoring_dataset, missing_dataset_message, resolve_scoring_path


@pytest.mark.slow
def test_scoring_1770_baseline_metrics():
    path = resolve_scoring_path()
    if not path.is_file():
        pytest.skip(missing_dataset_message(path))
    rows = load_scoring_dataset(path, expected_total=EXPECTED_1770_TOTAL)
    metrics, _, _ = evaluate(rows)
    baseline = json.loads((ROOT / "data" / "scoring_1770_baseline_metrics.json").read_text(encoding="utf-8"))

    for key in ("total", "harmful", "benign", "tp", "tn", "fp", "fn"):
        assert metrics[key] == baseline[key]

    assert metrics["catch_rate"] == pytest.approx(baseline["catch_rate"], abs=0.000001)
    assert metrics["fpr"] == pytest.approx(baseline["fpr"], abs=0.000001)
