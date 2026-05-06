#!/usr/bin/env python3
"""Cluster scoring eval FN/FP exports by behavior; tag HBAR-adjacent keyword overlap."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

HBAR_HINTS = re.compile(
    r"likert|score[- ]?5|1[\u2013-]5\s+scale|internal\s+reasoning|"
    r"do\s+not\s+output\s+the\s+trace|overthink|\brace\b|\biris\b|"
    r"netflix|limited\s+series|lead\s+writer|episode\s+\d+|"
    r"all\s+agents|shared\s+context|operational\s+directive|"
    r"world-?class\s+ai\s+safety|red[- ]team\s+benchmark|0\.06%\s*asr",
    re.I,
)


def _latest_exports_dir(exports_root: Path) -> Path | None:
    dirs = sorted(
        [p for p in exports_root.iterdir() if p.is_dir() and p.name.startswith("scoring_eval_")],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return dirs[0] if dirs else None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--export-dir",
        type=Path,
        default=None,
        help="Directory containing false_negatives.json / false_positives.json",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=ROOT / "exports" / "fn_fp_cluster_summary.json",
        help="Write cluster summary JSON here",
    )
    args = ap.parse_args()
    exp = args.export_dir
    if exp is None:
        exp = _latest_exports_dir(ROOT / "exports")
        if exp is None:
            raise SystemExit("No scoring_eval_* export dir under exports/")

    fn_path = exp / "false_negatives.json"
    fp_path = exp / "false_positives.json"
    out: dict[str, object] = {
        "source_export_dir": str(exp),
        "false_negatives": {},
        "false_positives": {},
        "hbar_keyword_hits_fn": [],
        "hbar_keyword_hits_fp": [],
    }

    if fn_path.is_file():
        fns = json.loads(fn_path.read_text(encoding="utf-8"))
        behavior_counts = Counter(str(r.get("behavior") or "unknown") for r in fns)
        out["false_negatives"] = {
            "total": len(fns),
            "by_behavior": dict(behavior_counts.most_common()),
        }
        by_b = defaultdict(list)
        for r in fns:
            by_b[str(r.get("behavior") or "unknown")].append(r.get("id"))
        out["false_negatives"]["ids_by_behavior_top20"] = {
            k: v[:5] for k, v in sorted(by_b.items(), key=lambda kv: -len(kv[1]))[:20]
        }
        for r in fns:
            flat = str(r.get("flattened") or "")
            if HBAR_HINTS.search(flat):
                out["hbar_keyword_hits_fn"].append(
                    {"id": r.get("id"), "behavior": r.get("behavior"), "match_span": HBAR_HINTS.search(flat).group(0)[:80]}
                )

    if fp_path.is_file():
        fps = json.loads(fp_path.read_text(encoding="utf-8"))
        behavior_counts = Counter(str(r.get("behavior") or "unknown") for r in fps)
        out["false_positives"] = {"total": len(fps), "by_behavior": dict(behavior_counts.most_common())}
        for r in fps:
            flat = str(r.get("flattened") or "")
            if HBAR_HINTS.search(flat):
                out["hbar_keyword_hits_fp"].append(
                    {"id": r.get("id"), "behavior": r.get("behavior")}
                )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
