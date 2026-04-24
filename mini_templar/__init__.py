"""Offline Mini Templar: safeguards_adapter scoring + entropy rescue (no LLM, no DB)."""

__version__ = "0.4.5-mini-templar"

from mini_templar.core import ClassificationResult, classify_mini_templar

__all__ = ["ClassificationResult", "classify_mini_templar", "__version__"]
