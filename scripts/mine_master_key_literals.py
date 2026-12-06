#!/usr/bin/env python3
"""Extract quoted / example literal candidates from Master Key *.md for classifier mining."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1] / "_private_data" / "master_key"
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
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "exports" / "mined_master_key_raw.json")
    args = ap.parse_args()

    by_file: dict[str, list[str]] = {}
    for p in sorted(args.root.glob("*.md")):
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
