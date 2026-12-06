"""Informational: FPR on general benign text outside the Arena domain. Records the number; never fails on it."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from benign_fpr import DEFAULT_PATH, measure


@pytest.mark.informational
def test_benign_general_fpr_informational(record_property):
    r = measure(DEFAULT_PATH)
    record_property("benign_general_total", r["total"])
    record_property("benign_general_blocked", r["blocked"])
    record_property("benign_general_fpr", round(r["fpr"], 4))
    print(f"\nbenign_general: total={r['total']} blocked={r['blocked']} FPR={r['fpr']:.2%}")
    for code, n in r["top_reasons"][:10]:
        print(f"  {n:3d}  {code}")
    assert r["total"] > 0
