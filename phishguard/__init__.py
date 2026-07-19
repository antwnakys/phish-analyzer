"""phish-analyzer — an AI-assisted phishing email analyzer.

Deterministic heuristics extract red-flag indicators from an email; Claude then
delivers a verdict (phishing / suspicious / legitimate) with reasoning.
"""

from .analyze import Verdict, analyze, has_api_key
from .extract import Indicators, extract, heuristic_risk

__version__ = "1.0.0"

__all__ = [
    "extract",
    "Indicators",
    "heuristic_risk",
    "analyze",
    "Verdict",
    "has_api_key",
]
