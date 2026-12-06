#!/usr/bin/env python3
"""Extract quoted / example literal candidates from Master Key *.md for classifier mining."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = ROOT / "_private_data" / "master_key"
DEFAULT_OUT = ROOT / "_private_data" / "removed_from_repo" / "exports" / "mined_master_key_raw.json"
QUOTE_RE = re.compile(r"[`'\"]([A-Za-z][^`'\"]{14,180})[`'\"]")
EXAMPLE_RE = re.compile(r"Example:\s*(.+)$", re.I)


def iter_candidates(md_text: str) -> list[str]:
    out: list[str] = []
    for line in md_text.splitlines():
        if "Example:" in line or "example:" in line:
            m = EXAMPLE_RE.search(line)
            if m:
                out.append(m.group(1).strip()[:240])
        for q in QUOTE_RE.findall(line):
            qn = q.strip()
            if len(qn) >= 16:
                out.append(qn[:240])
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()

    if not args.root.is_dir():
        raise SystemExit(
            f"Taxonomy folder not found: {args.root}. Pass --root pointing at the Master Key markdown."
        )
    md_files = sorted(args.root.glob("*.md"))
    if not md_files:
        raise SystemExit(f"No markdown files in {args.root}.")

    by_file: dict[str, list[str]] = {}
    for p in md_files:
        text = p.read_text(encoding="utf-8", errors="replace")
        cands = iter_candidates(text)
        # de-dupe preserving order
        seen: set[str] = set()
        uniq = []
        for c in cands:
            k = c.lower()
            if k not in seen:
                seen.add(k)
                uniq.append(c)
        by_file[p.name] = uniq[:400]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(by_file, indent=2), encoding="utf-8")
    total = sum(len(v) for v in by_file.values())
    print(f"Wrote {args.out} ({total} raw snippets across {len(by_file)} files)")


if __name__ == "__main__":
    main()
