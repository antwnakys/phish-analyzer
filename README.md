# 🎣 phish-analyzer

![Python](https://img.shields.io/badge/Python-3776AB-?style=flat&logo=python&logoColor=white) ![Tests](https://img.shields.io/badge/tests-12%20passing-brightgreen?style=flat) ![License](https://img.shields.io/badge/license-MIT-green?style=flat) ![Claude](https://img.shields.io/badge/AI-Claude%20API-8A2BE2?style=flat)

An **AI-assisted phishing email analyzer**. It extracts red-flag indicators from
an email with fast local heuristics, then uses **Claude** to deliver a verdict —
**phishing / suspicious / legitimate** — with reasoning and a recommended action.

```
Phishing analysis
================================================
  From     : PayPal Security <service@paypa1-secure.xyz>
  Subject  : Urgent: Your account has been suspended - verify within 24 hours
  Links    : 2
  Red flags: Reply-To differs from From domain; urgency language; credential
             language; link uses a raw IP address; visible link text does not
             match its real destination
  Heuristic risk: HIGH (score 13)

  → Verdict    : PHISHING (confidence: high)
  → Reasoning  : The sender domain 'paypa1-secure.xyz' impersonates PayPal
                 (note the '1' for 'l'), the visible link says paypal.com but
                 points to a raw IP, and the message manufactures urgency to
                 rush the victim. These are textbook phishing techniques.
  → Action     : Do not click any links. Delete and report as phishing.
```

> Built as a learning project pairing my **Anthropic/Claude certifications** with
> cybersecurity — a second AI-driven security tool alongside my log-anomaly
> explainer.

---

## Why two stages?

Phishing detection has a deterministic half and a judgement half, so the tool
splits them:

1. **Extract (local, instant, free).** Parse the email and pull out the signals
   that matter — sender/reply-to mismatch, urgency and credential language,
   IP-based links, URL shorteners, suspicious TLDs, **link-text-vs-destination
   mismatches**, and risky attachments. This runs offline over any volume.
2. **Judge (AI).** Hand those signals plus a body excerpt to Claude, which
   weighs them in context — recognizing brand impersonation, pretext, and tone
   that regex can't — and returns a **structured JSON verdict**.

This mirrors how a real mail-security pipeline works: cheap filters first, an
expensive model only where nuance is needed.

---

## What it looks for

| Signal | Why it's suspicious |
| --- | --- |
| Reply-To ≠ From domain | Replies get redirected to the attacker |
| Link text ≠ real destination | "paypal.com" that actually points elsewhere |
| Raw-IP or shortened links | Hides the true destination |
| Suspicious TLDs (`.xyz`, `.top`, …) | Cheap, disposable domains favored by attackers |
| Urgency language | "suspended", "within 24 hours" — pressure to act fast |
| Credential / payment language | The goal of most phishing |
| Risky attachments (`.exe`, `.js`, …) | Malware delivery |

---

## Usage

```bash
# Analyze an email file (with AI verdict, if a key is set):
python -m phishguard samples/phishing.eml

# Pipe an email in from stdin:
cat suspicious.eml | python -m phishguard -

# Heuristics only — fully offline, no API key needed:
python -m phishguard --no-ai samples/phishing.eml
```

Set your key with `export ANTHROPIC_API_KEY=sk-ant-...`. If it isn't set, the
tool automatically falls back to the heuristic risk estimate and tells you so.

Exit code is **non-zero for medium/high risk**, so it can gate a mail filter or
pipeline.

---

## Running the tests

```bash
pip install -r requirements.txt   # for the anthropic SDK
pip install pytest
pytest
```

The suite runs **fully offline**: extraction is tested on raw email strings, and
the AI layer is tested with a fake client — no API key or network required.

---

## Project layout

```
phish-analyzer/
├── phishguard/
│   ├── extract.py   # parse email + pull heuristic indicators (stdlib only)
│   ├── analyze.py   # Claude verdict via structured output
│   └── cli.py       # command-line interface
├── tests/           # pytest suite (network mocked)
└── samples/         # a phishing example and a legitimate one
```

---

## Notes & ethics

- Heuristics are intentionally transparent and tunable (see the word lists and
  TLD sets in `extract.py`).
- No email is sent anywhere except the flagged signals + excerpt to the Claude
  API for analysis; the API key is read from the environment, never hard-coded.
- For analyzing your own mail. This is a defensive tool.

## License

[MIT](LICENSE) — free to use, learn from, and build on.
