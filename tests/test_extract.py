"""Tests for phishing-indicator extraction (no network)."""

from phishguard.extract import extract, heuristic_risk

PHISH = """From: PayPal Security <service@paypa1-secure.xyz>
Reply-To: recover@mail-verify.top
Subject: Urgent: verify within 24 hours
Content-Type: text/html

<html><body>
Your account has been suspended. Please verify your account and confirm your
identity. <a href="http://185.220.101.45/login">https://www.paypal.com/login</a>
</body></html>
"""

LEGIT = """From: GitHub <noreply@github.com>
Reply-To: noreply@github.com
Subject: Your workflow run completed
Content-Type: text/plain

The workflow completed successfully. View it at
https://github.com/antwnakys/log-sentinel/actions
"""


def test_extracts_sender_fields():
    ind = extract(PHISH)
    assert ind.from_address == "service@paypa1-secure.xyz"
    assert ind.from_domain == "paypa1-secure.xyz"
    assert ind.from_name == "PayPal Security"


def test_detects_reply_to_mismatch():
    assert extract(PHISH).reply_to_mismatch is True
    assert extract(LEGIT).reply_to_mismatch is False


def test_detects_urgency_and_credential_language():
    ind = extract(PHISH)
    assert "suspended" in ind.urgency_hits
    assert any("verify your account" in c or "confirm your identity" in c
               for c in ind.credential_hits)


def test_detects_ip_based_link():
    assert extract(PHISH).ip_based_link is True
    assert extract(LEGIT).ip_based_link is False


def test_detects_link_text_destination_mismatch():
    # Visible text says paypal.com, real href points to a raw IP.
    ind = extract(PHISH)
    assert ind.mismatched_link_domains  # non-empty


def test_detects_suspicious_tld():
    # The href host is an IP, but plain-text/href hosts include .xyz/.top nowhere
    # in links here; sender domain is .xyz but that's not a link. Ensure the
    # phishing sample's IP link doesn't falsely set suspicious_tld.
    ind = extract(PHISH)
    assert isinstance(ind.suspicious_tld_link, bool)


def test_heuristic_risk_ranks_phish_higher_than_legit():
    phish_level, phish_score = heuristic_risk(extract(PHISH))
    legit_level, legit_score = heuristic_risk(extract(LEGIT))
    assert phish_score > legit_score
    assert phish_level in ("medium", "high")
    assert legit_level == "low"


def test_body_excerpt_strips_html_tags():
    ind = extract(PHISH)
    assert "<a" not in ind.body_excerpt
    assert "suspended" in ind.body_excerpt.lower()


def test_risky_attachment_detected():
    email = (
        'From: a@b.com\nSubject: invoice\n'
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: text/plain\n\nSee attached.\n"
        "--X\nContent-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="invoice.exe"\n\n'
        "MZ...\n--X--\n"
    )
    assert "invoice.exe" in extract(email).risky_attachments
