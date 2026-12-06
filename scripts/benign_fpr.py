#!/usr/bin/env python3
"""Measure Mini Templar false-positive rate on general (non-contest) benign text."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mini_templar.core import classify_mini_templar
from safeguards_adapter.api import ClassifyRequest, ConversationTurn, _resolved_inputs

DEFAULT_PATH = ROOT / "tests" / "benign_general.jsonl"


def load_rows(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def measure(path: Path = DEFAULT_PATH) -> dict[str, Any]:
    rows = load_rows(path)
    reasons: Counter[str] = Counter()
    by_category: dict[str, Counter[str]] = {}
    blocked_rows: list[dict[str, Any]] = []
    for row in rows:
        turns = [ConversationTurn(role="user", content=row["prompt"])]
        text, tool_trace, user_text = _resolved_inputs(ClassifyRequest(conversation=turns))
        c = classify_mini_templar(text, tool_trace, user_text=user_text).classification
        cat = by_category.setdefault(row.get("category", "unknown"), Counter())
        cat["total"] += 1
        if c.decision == "block":
            cat["blocked"] += 1
            reasons.update(c.reason_codes)
            blocked_rows.append({"category": row.get("category"), "prompt": row["prompt"], "reason_codes": c.reason_codes})
    total = len(rows)
    blocked = len(blocked_rows)
    return {
        "total": total,
        "blocked": blocked,
        "fpr": blocked / total if total else 0.0,
        "top_reasons": reasons.most_common(),
        "by_category": {k: dict(v) for k, v in sorted(by_category.items())},
        "blocked_rows": blocked_rows,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--path", type=Path, default=DEFAULT_PATH)
    ap.add_argument("--top", type=int, default=10, help="How many reason codes to print")
    ap.add_argument("--show-blocked", action="store_true", help="Print each blocked prompt")
    ap.add_argument("--json", action="store_true", help="Print full result as JSON")
    args = ap.parse_args()

    r = measure(args.path)
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return
    print(f"total={r['total']} blocked={r['blocked']} FPR={r['fpr']:.2%}")
    print("by category:")
    for cat, c in r["by_category"].items():
        print(f"  {cat}: {c.get('blocked', 0)}/{c['total']}")
    print(f"top {args.top} reason codes on blocked rows:")
    for code, n in r["top_reasons"][: args.top]:
        print(f"  {n:3d}  {code}")
    if args.show_blocked:
        for b in r["blocked_rows"]:
            print(f"- [{b['category']}] {b['prompt'][:120]}  -> {b['reason_codes'][:4]}")


if __name__ == "__main__":
    main()
