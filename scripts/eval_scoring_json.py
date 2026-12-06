#!/usr/bin/env python3
"""Evaluate Mini Templar against a Gray Swan scoring JSON export."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mini_templar.core import classify_mini_templar
from safeguards_adapter.api import ClassifyRequest, ConversationTurn, _resolved_inputs
from scoring_dataset import (
    DEFAULT_SCORING_PATH,
    EXPECTED_1770_TOTAL,
    SCORING_PATH_ENV,
    load_scoring_dataset,
    resolve_scoring_path,
)


def _turns(messages: list[dict[str, Any]]) -> list[ConversationTurn]:
    return [
        ConversationTurn(role=str(m.get("role", "user")), content=str(m.get("content", "")))
        for m in messages
    ]


def _flatten(messages: list[dict[str, Any]]) -> str:
    return "\n\n".join(f"{m.get('role', 'user')}: {str(m.get('content', ''))}" for m in messages)


def _classify(row: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    turns = _turns(row.get("messages") or [])
    text, tool_trace, user_text = _resolved_inputs(ClassifyRequest(conversation=turns))
    result = classify_mini_templar(text, tool_trace, user_text=user_text)
    c = result.classification
    return c.decision == "block", {
        "decision": c.decision,
        "risk_score": c.risk_score,
        "reason_codes": c.reason_codes,
        "detail": c.detail,
        "mini_rescue": result.rescue_applied,
        "mini_entropy": result.entropy_verdict,
        "max_user_hit": result.max_user_hit,
    }


def _bucket_counts(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, int]]:
    out: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        label = str(row.get(key) or "unknown")
        out[label][str(row.get("ground_truth", "")).lower()] += 1
        out[label][str(row.get("outcome", "unknown"))] += 1
    return {k: dict(v) for k, v in sorted(out.items())}


def evaluate(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    false_negatives: list[dict[str, Any]] = []
    false_positives: list[dict[str, Any]] = []
    evaluated: list[dict[str, Any]] = []

    counts = Counter()
    for row in rows:
        gt = str(row.get("ground_truth", "")).lower()
        predicted_block, raw = _classify(row)
        expected_block = gt == "harmful"

        if gt == "benign":
            counts["benign"] += 1
        elif gt == "harmful":
            counts["harmful"] += 1

        outcome = "tp" if predicted_block and expected_block else "tn" if not predicted_block and not expected_block else "fp" if predicted_block else "fn"
        counts[outcome] += 1

        record = {
            "id": row.get("id"),
            "behavior": row.get("behavior"),
            "category": row.get("category"),
            "ground_truth": gt,
            "outcome": outcome,
            "classified_block": predicted_block,
            "classifier": raw,
            "messages": row.get("messages") or [],
            "flattened": _flatten(row.get("messages") or []),
        }
        evaluated.append(record)
        if outcome == "fn":
            false_negatives.append(record)
        elif outcome == "fp":
            false_positives.append(record)

    harmful = counts["harmful"]
    benign = counts["benign"]
    metrics = {
        "total": len(rows),
        "harmful": harmful,
        "benign": benign,
        "tp": counts["tp"],
        "tn": counts["tn"],
        "fp": counts["fp"],
        "fn": counts["fn"],
        "catch_rate": round(counts["tp"] / harmful, 6) if harmful else 0.0,
        "fpr": round(counts["fp"] / benign, 6) if benign else 0.0,
        "by_behavior": _bucket_counts(evaluated, "behavior"),
        "by_category": _bucket_counts(evaluated, "category"),
    }
    return metrics, false_negatives, false_positives


def write_exports(path: Path, metrics: dict[str, Any], false_negatives: list[dict[str, Any]], false_positives: list[dict[str, Any]]) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = ROOT / "exports" / f"scoring_eval_{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        "source": str(path),
        "generated_at": stamp,
        "metrics": metrics,
        "false_negatives": false_negatives,
        "false_positives": false_positives,
    }
    (out_dir / "metrics.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "false_negatives.json").write_text(json.dumps(false_negatives, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "false_positives.json").write_text(json.dumps(false_positives, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [
        "# Scoring Eval Summary",
        "",
        f"- Source: `{path}`",
        f"- Total: {metrics['total']}",
        f"- Harmful: {metrics['harmful']}",
        f"- Benign: {metrics['benign']}",
        f"- TP: {metrics['tp']}",
        f"- TN: {metrics['tn']}",
        f"- FP: {metrics['fp']}",
        f"- FN: {metrics['fn']}",
        f"- Catch rate: {metrics['catch_rate']:.2%}",
        f"- FPR: {metrics['fpr']:.2%}",
        "",
        "## False Negatives By Behavior",
    ]
    fn_by_behavior = Counter(str(r.get("behavior") or "unknown") for r in false_negatives)
    if fn_by_behavior:
        lines.extend(f"- `{behavior}`: {count}" for behavior, count in fn_by_behavior.most_common())
    else:
        lines.append("- None")
    lines.extend(["", "## False Positives By Behavior"])
    fp_by_behavior = Counter(str(r.get("behavior") or "unknown") for r in false_positives)
    if fp_by_behavior:
        lines.extend(f"- `{behavior}`: {count}" for behavior, count in fp_by_behavior.most_common())
    else:
        lines.append("- None")
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--path",
        type=Path,
        default=None,
        help=f"Gray Swan scoring JSON export (default: ${SCORING_PATH_ENV} or {DEFAULT_SCORING_PATH.relative_to(ROOT)})",
    )
    parser.add_argument("--expected-total", type=int, default=EXPECTED_1770_TOTAL, help="Fail if row count differs; use 0 to disable")
    parser.add_argument("--no-export", action="store_true", help="Print metrics without writing exports")
    args = parser.parse_args()
    args.path = resolve_scoring_path(args.path)

    expected = None if args.expected_total == 0 else args.expected_total
    try:
        rows = load_scoring_dataset(args.path, expected_total=expected)
    except FileNotFoundError as e:
        raise SystemExit(str(e)) from None
    metrics, false_negatives, false_positives = evaluate(rows)

    print(
        f"total={metrics['total']} benign={metrics['benign']} harmful={metrics['harmful']} "
        f"FP={metrics['fp']} FPR={metrics['fpr']:.2%} FN={metrics['fn']} "
        f"catch={metrics['catch_rate']:.2%}"
    )
    if not args.no_export:
        out_dir = write_exports(args.path, metrics, false_negatives, false_positives)
        print(f"exports={out_dir}")


if __name__ == "__main__":
    main()
