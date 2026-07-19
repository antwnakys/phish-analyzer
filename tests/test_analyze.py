"""Tests for the AI analysis layer, with the Anthropic client faked."""

import json
from types import SimpleNamespace

from phishguard.analyze import MODEL, Verdict, analyze
from phishguard.extract import extract

PHISH = """From: PayPal Security <service@paypa1-secure.xyz>
Reply-To: recover@mail-verify.top
Subject: Urgent: verify within 24 hours
Content-Type: text/plain

Your account is suspended. Verify your account now.
http://185.220.101.45/login
"""

PAYLOAD = {
    "verdict": "phishing",
    "confidence": "high",
    "red_flags": ["Reply-To mismatch", "IP-based link", "urgency language"],
    "reasoning": "Sender domain impersonates PayPal and the link points to a raw IP.",
    "recommended_action": "Do not click. Delete and report as phishing.",
}


class FakeMessages:
    def __init__(self, payload):
        self.payload = payload
        self.last_kwargs = None

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        block = SimpleNamespace(type="text", text=json.dumps(self.payload))
        return SimpleNamespace(content=[block])


class FakeClient:
    def __init__(self, payload):
        self.messages = FakeMessages(payload)


def test_analyze_parses_verdict():
    client = FakeClient(PAYLOAD)
    v = analyze(extract(PHISH), client=client)
    assert isinstance(v, Verdict)
    assert v.verdict == "phishing"
    assert v.confidence == "high"
    assert "IP-based link" in v.red_flags


def test_analyze_uses_model_and_schema():
    client = FakeClient(PAYLOAD)
    analyze(extract(PHISH), client=client)
    kwargs = client.messages.last_kwargs
    assert kwargs["model"] == MODEL
    schema = kwargs["output_config"]["format"]["schema"]
    assert schema["properties"]["verdict"]["enum"] == ["phishing", "suspicious", "legitimate"]


def test_prompt_includes_extracted_signals():
    client = FakeClient(PAYLOAD)
    analyze(extract(PHISH), client=client)
    prompt = client.messages.last_kwargs["messages"][0]["content"]
    assert "paypa1-secure.xyz" in prompt
    assert "185.220.101.45" in prompt
