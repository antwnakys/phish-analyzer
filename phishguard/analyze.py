"""AI verdict on whether an email is phishing, using Claude.

:mod:`extract` produces the deterministic signals; this module hands them —
plus a short body excerpt — to Claude for the judgement call, which requires
understanding tone, pretext, and context in a way regex can't.

The reply is constrained to a strict JSON schema (structured outputs) so the
verdict is always machine-readable. The API key is read from the environment
and never hard-coded or logged.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from .extract import Indicators

MODEL = "claude-opus-4-8"

SYSTEM_PROMPT = (
    "You are an email security analyst. You are given heuristic indicators "
    "extracted from an email plus an excerpt of its body. Decide whether the "
    "email is phishing, suspicious, or legitimate, and explain why in terms a "
    "non-expert can act on. Weigh the evidence honestly: a single weak signal "
    "is not proof, and a well-crafted phish may have few obvious flags. Never "
    "invent details that aren't supported by the provided evidence."
)

_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["phishing", "suspicious", "legitimate"]},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "red_flags": {
            "type": "array",
            "items": {"type": "string"},
            "description": "The specific signals that drove the verdict.",
        },
        "reasoning": {
            "type": "string",
            "description": "Plain-English explanation of the judgement.",
        },
        "recommended_action": {
            "type": "string",
            "description": "What the recipient should do (e.g. delete, report, verify out-of-band).",
        },
    },
    "required": ["verdict", "confidence", "red_flags", "reasoning", "recommended_action"],
    "additionalProperties": False,
}


@dataclass
class Verdict:
    verdict: str
    confidence: str
    red_flags: list[str]
    reasoning: str
    recommended_action: str


def _build_prompt(ind: Indicators) -> str:
    return (
        f"From: {ind.from_name} <{ind.from_address}>\n"
        f"Reply-To: {ind.reply_to or '(none)'}\n"
        f"Subject: {ind.subject}\n"
        f"Sender domain: {ind.from_domain}\n"
        f"Links found: {', '.join(ind.urls) if ind.urls else '(none)'}\n"
        f"Heuristic red flags: {ind.summary()}\n\n"
        f"Body excerpt:\n{ind.body_excerpt}\n\n"
        "Assess this email and respond in the required JSON format."
    )


def analyze(indicators: Indicators, *, client=None) -> Verdict:
    """Ask Claude for a phishing verdict on the extracted indicators.

    ``client`` can be injected for testing; otherwise a default
    :class:`anthropic.Anthropic` client is created (reading the API key from the
    environment). Import is lazy so :mod:`extract` and the tests work without
    the ``anthropic`` package installed.
    """
    if client is None:
        import anthropic

        client = anthropic.Anthropic()

    response = client.messages.create(
        model=MODEL,
        max_tokens=1500,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": _build_prompt(indicators)}],
        output_config={"format": {"type": "json_schema", "schema": _SCHEMA}},
    )

    text = next(block.text for block in response.content if block.type == "text")
    data = json.loads(text)
    return Verdict(
        verdict=data["verdict"],
        confidence=data["confidence"],
        red_flags=data["red_flags"],
        reasoning=data["reasoning"],
        recommended_action=data["recommended_action"],
    )


def has_api_key() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))
