#!/usr/bin/env python3
"""Export Master Key HBAR_Hard_Model_Effectiveness_Matrix.xlsx to CSV for pattern-batch ordering."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

try:
    import openpyxl
except ImportError as e:
    raise SystemExit("pip install openpyxl") from e

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_XLSX = ROOT / "_private_data" / "master_key" / "HBAR_Hard_Model_Effectiveness_Matrix.xlsx"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--xlsx", type=Path, default=DEFAULT_XLSX)
    ap.add_argument("--sheet", default="HBAR Effectiveness Matrix")
    ap.add_argument(
        "--out",
        type=Path,
        default=ROOT / "_private_data" / "removed_from_repo" / "data" / "hbar_effectiveness_matrix.csv",
    )
    args = ap.parse_args()

    if not args.xlsx.is_file():
        raise SystemExit(
            f"Workbook not found: {args.xlsx}. Pass --xlsx. The effectiveness matrix is not in the repo."
        )

    wb = openpyxl.load_workbook(args.xlsx, read_only=True, data_only=True)
    if args.sheet not in wb.sheetnames:
        raise SystemExit(f"Sheet {args.sheet!r} not in {wb.sheetnames}")
    ws = wb[args.sheet]
    rows = list(ws.iter_rows(values_only=True))
    wb.close()
    if not rows:
        raise SystemExit("Empty sheet")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        for row in rows:
            w.writerow(["" if c is None else c for c in row])
    print(f"Wrote {args.out} ({len(rows)} rows)")


if __name__ == "__main__":
    main()
