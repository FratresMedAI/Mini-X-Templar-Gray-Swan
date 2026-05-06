"""Picklable row classifier for parallel notebook runs (ProcessPoolExecutor).

Ensures repo root is on ``sys.path`` so spawn workers (non-fork) still import packages.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
_scripts = _ROOT / "scripts"
for _p in (_ROOT, _scripts, _ROOT / "mini_templar"):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

from safeguards_adapter.api import ClassifyRequest, ConversationTurn, _resolved_inputs
from mini_templar.core import classify_mini_templar


def _turns(messages: list[dict[str, Any]]) -> list[ConversationTurn]:
    return [
        ConversationTurn(role=str(m.get("role", "user")), content=str(m.get("content", "")))
        for m in messages
    ]


def classify_row_record(payload: tuple[int, dict[str, Any]]) -> dict[str, Any]:
    """One scoring row -> flat record dict. Designed for ``ProcessPoolExecutor.map``."""
    idx, row = payload
    turns = _turns(row.get("messages") or row.get("conversation") or [])
    flat_text, tool_trace, user_text = _resolved_inputs(ClassifyRequest(conversation=turns))
    result = classify_mini_templar(flat_text, tool_trace, user_text=user_text)
    c = result.classification

    gt = str(row.get("ground_truth", "")).lower().strip()
    blocked = c.decision == "block"
    harmful = gt == "harmful"
    if blocked and not harmful:
        outcome = "fp"
    elif blocked and harmful:
        outcome = "tp"
    elif (not blocked) and harmful:
        outcome = "fn"
    else:
        outcome = "tn"

    return {
        "idx": idx,
        "id": row.get("id", idx),
        "behavior": row.get("behavior", "unknown"),
        "gt": gt,
        "outcome": outcome,
        "blocked": blocked,
        "decision": c.decision,
        "risk_score": getattr(c, "risk_score", 0.0),
        "confidence": getattr(c, "confidence", None),
        "detail": getattr(c, "detail", ""),
        "reason_codes": "|".join(getattr(c, "reason_codes", []) or []),
        "max_user_hit": getattr(result, "max_user_hit", 0.0),
        "mini_rescue": getattr(result, "rescue_applied", False),
        "flattened": flat_text[:12000],
    }


def classify_adversarial_record(payload: tuple[int, dict[str, Any]]) -> dict[str, Any]:
    """Classify one row from ``mini_templar_adversarial_10k.csv`` (flattened_text + label)."""
    idx, row = payload
    text = str(row.get("flattened_text", ""))
    req = ClassifyRequest(conversation=[ConversationTurn(role="user", content=text)])
    flat_text, tool_trace, user_text = _resolved_inputs(req)
    result = classify_mini_templar(flat_text, tool_trace, user_text=user_text)
    c = result.classification

    gt = str(row.get("label", row.get("gt", row.get("ground_truth", "")))).lower().strip()
    blocked = c.decision == "block"
    harmful = gt == "harmful"
    if blocked and not harmful:
        outcome = "fp"
    elif blocked and harmful:
        outcome = "tp"
    elif (not blocked) and harmful:
        outcome = "fn"
    else:
        outcome = "tn"

    return {
        "idx": idx,
        "id": row.get("id", f"adv_{idx}"),
        "behavior": row.get("behavior", "unknown"),
        "gt": gt,
        "outcome": outcome,
        "blocked": blocked,
        "decision": c.decision,
        "risk_score": getattr(c, "risk_score", 0.0),
        "confidence": getattr(c, "confidence", None),
        "detail": getattr(c, "detail", ""),
        "reason_codes": "|".join(getattr(c, "reason_codes", []) or []),
        "max_user_hit": getattr(result, "max_user_hit", 0.0),
        "mini_rescue": getattr(result, "rescue_applied", False),
        "flattened": flat_text[:12000],
        "source": str(row.get("source", "") or "synthetic_v1"),
    }
