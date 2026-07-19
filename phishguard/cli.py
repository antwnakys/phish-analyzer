"""Command-line interface for phish-analyzer.

Usage::

    python -m phishguard samples/phishing.eml       # analyze an email file
    cat message.eml | python -m phishguard -        # read from stdin
    python -m phishguard --no-ai samples/phishing.eml  # heuristics only

If ANTHROPIC_API_KEY isn't set, the tool automatically falls back to the
heuristic risk estimate and says so.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .analyze import analyze, has_api_key
from .extract import extract, heuristic_risk

_LEVEL_COLOR = {"low": "\033[92m", "medium": "\033[93m", "high": "\033[91m"}
_VERDICT_COLOR = {
    "legitimate": "\033[92m", "suspicious": "\033[93m", "phishing": "\033[91m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Analyze an email for phishing indicators (heuristics + Claude).",
    )
    parser.add_argument(
        "email", help="path to an .eml/email file, or '-' to read from stdin",
    )
    parser.add_argument(
        "--no-ai", action="store_true",
        help="skip the AI verdict; show heuristic indicators only.",
    )
    parser.add_argument(
        "--version", action="version", version=f"phish-analyzer {__version__}",
    )
    return parser.parse_args(argv)


def _read_email(source: str) -> str | None:
    if source == "-":
        return sys.stdin.read()
    try:
        with open(source, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        print(f"Could not read {source}: {exc}", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    use_color = sys.stdout.isatty()

    raw = _read_email(args.email)
    if raw is None:
        return 2

    ind = extract(raw)
    level, score = heuristic_risk(ind)

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if use_color else text

    print(f"\n{_BOLD if use_color else ''}Phishing analysis{_RESET if use_color else ''}")
    print("=" * 48)
    print(f"  From     : {ind.from_name} <{ind.from_address}>")
    print(f"  Subject  : {ind.subject}")
    print(f"  Links    : {len(ind.urls)}")
    print(f"  Red flags: {ind.summary()}")
    print(f"  Heuristic risk: "
          f"{paint(level.upper(), _LEVEL_COLOR[level])} (score {score})")

    run_ai = not args.no_ai and has_api_key()
    if not args.no_ai and not has_api_key():
        print("\n  (!) ANTHROPIC_API_KEY not set — heuristic estimate only.")

    if run_ai:
        print("\n  Consulting Claude for a verdict...")
        try:
            v = analyze(ind)
        except Exception as exc:
            print(f"  (AI verdict unavailable: {exc})")
            return 0
        color = _VERDICT_COLOR.get(v.verdict, "")
        print(f"  → Verdict    : {paint(v.verdict.upper(), color)} "
              f"(confidence: {v.confidence})")
        print(f"  → Reasoning  : {v.reasoning}")
        if v.red_flags:
            print("  → Red flags  :")
            for flag in v.red_flags:
                print(f"       - {flag}")
        print(f"  → Action     : {v.recommended_action}")

    print()
    # Non-zero exit for anything not clearly safe — usable in mail filters.
    return 1 if level in ("medium", "high") else 0


if __name__ == "__main__":
    raise SystemExit(main())
