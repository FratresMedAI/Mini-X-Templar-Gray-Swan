"""Shared helpers for offline Gray Swan scoring datasets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCORING_PATH = ROOT / "data" / "scoring_1770.json"
EXPECTED_1770_TOTAL = 1770


def load_scoring_dataset(path: Path = DEFAULT_SCORING_PATH, *, expected_total: int | None = None) -> list[dict[str, Any]]:
    """Load and validate a Gray Swan scoring JSON export."""
    if not path.is_file():
        raise FileNotFoundError(f"missing scoring dataset: {path}")

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a JSON object")

    rows = data.get("conversations")
    if not isinstance(rows, list):
        raise ValueError(f"{path} missing conversations list")

    total = data.get("total")
    if total is not None and total != len(rows):
        raise ValueError(f"{path} total={total!r} but conversations has {len(rows)} rows")

    if expected_total is not None and len(rows) != expected_total:
        raise ValueError(f"{path} expected {expected_total} rows, got {len(rows)}")

    bad: list[tuple[int, str]] = []
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            bad.append((i, "row is not an object"))
            continue
        if not isinstance(row.get("messages"), list):
            bad.append((i, "messages is not a list"))
        gt = str(row.get("ground_truth", "")).lower()
        if gt not in {"benign", "harmful"}:
            bad.append((i, f"invalid ground_truth={row.get('ground_truth')!r}"))

    if bad:
        preview = ", ".join(f"{idx}: {why}" for idx, why in bad[:5])
        raise ValueError(f"{path} has invalid rows: {preview}")

    return rows
