"""Extract phishing indicators from an email (dependency-free).

This module parses a raw email and pulls out the *signals* that phishing
detection cares about — sender/reply-to mismatches, urgency and credential
language, and suspicious links — without making any judgement call itself.

Keeping extraction separate and deterministic means: (1) it runs instantly with
no network, over any volume of mail, and (2) the nuanced "is this actually
phishing?" decision is left to the AI layer, which reasons over these signals
plus the message text. It's the same filter-cheaply / reason-expensively shape a
real mail-security pipeline uses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_string
from email.message import Message
from email.utils import parseaddr

# Language commonly used to create false urgency or to solicit credentials.
URGENCY_WORDS = [
    "urgent", "immediately", "within 24 hours", "act now", "suspended",
    "suspend", "expire", "expires", "final notice", "last warning",
    "verify now", "limited time", "account locked",
]
CREDENTIAL_WORDS = [
    "password", "verify your account", "confirm your identity", "log in",
    "login", "sign in", "update your payment", "billing information",
    "social security", "bank account", "credit card", "confirm your password",
]

# TLDs and patterns that disproportionately show up in abusive links.
SUSPICIOUS_TLDS = {".xyz", ".top", ".zip", ".review", ".country", ".kim",
                   ".click", ".link", ".work", ".gq", ".tk", ".ml"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
                  "is.gd", "buff.ly", "rebrand.ly"}
RISKY_ATTACHMENTS = {".exe", ".scr", ".js", ".vbs", ".jar", ".bat", ".cmd",
                     ".com", ".hta", ".iso", ".zip", ".rar"}

_URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
_HREF_RE = re.compile(r'<a[^>]+href=["\']?(https?://[^"\'>\s]+)', re.IGNORECASE)
_IP_HOST_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE)


@dataclass
class Indicators:
    """The heuristic signals extracted from one email."""

    from_name: str
    from_address: str
    from_domain: str
    reply_to: str
    subject: str
    reply_to_mismatch: bool
    urgency_hits: list[str] = field(default_factory=list)
    credential_hits: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    ip_based_link: bool = False
    shortener_link: bool = False
    suspicious_tld_link: bool = False
    mismatched_link_domains: list[str] = field(default_factory=list)
    risky_attachments: list[str] = field(default_factory=list)
    body_excerpt: str = ""

    def summary(self) -> str:
        """A compact, factual digest handed to the AI for context."""
        flags = []
        if self.reply_to_mismatch:
            flags.append(f"Reply-To ({self.reply_to}) differs from From domain")
        if self.urgency_hits:
            flags.append(f"urgency language: {', '.join(self.urgency_hits[:5])}")
        if self.credential_hits:
            flags.append(f"credential/payment language: {', '.join(self.credential_hits[:5])}")
        if self.ip_based_link:
            flags.append("link uses a raw IP address")
        if self.shortener_link:
            flags.append("link uses a URL shortener")
        if self.suspicious_tld_link:
            flags.append("link uses a suspicious TLD")
        if self.mismatched_link_domains:
            flags.append("visible link text does not match its real destination")
        if self.risky_attachments:
            flags.append(f"risky attachments: {', '.join(self.risky_attachments)}")
        return "; ".join(flags) if flags else "no obvious heuristic red flags"


def heuristic_risk(ind: "Indicators") -> tuple[str, int]:
    """A quick, offline risk estimate from the indicators alone.

    Returns ``(level, score)`` where level is low/medium/high. This is a coarse
    fallback for when no AI key is available — the AI verdict is far more
    nuanced, but this still catches the blatant cases.
    """
    score = 0
    if ind.reply_to_mismatch:
        score += 2
    if ind.mismatched_link_domains:
        score += 3
    if ind.ip_based_link:
        score += 2
    if ind.suspicious_tld_link:
        score += 2
    if ind.shortener_link:
        score += 1
    if ind.risky_attachments:
        score += 3
    score += min(len(ind.urgency_hits), 3)
    score += min(len(ind.credential_hits), 3)

    level = "low" if score <= 2 else "medium" if score <= 5 else "high"
    return level, score


def _domain_of(address: str) -> str:
    return address.split("@", 1)[1].lower() if "@" in address else ""


def _registrable(host: str) -> str:
    """A rough 'domain.tld' from a hostname — enough to compare link targets."""
    parts = host.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _host_of(url: str) -> str:
    m = re.match(r"https?://([^/:?#]+)", url, re.IGNORECASE)
    return m.group(1).lower() if m else ""


def _body_text(msg: Message) -> tuple[str, list[str]]:
    """Return (best-effort text body, attachment filenames)."""
    attachments: list[str] = []
    text_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get("Content-Disposition") or "")
            filename = part.get_filename()
            if filename and "attachment" in disposition.lower():
                attachments.append(filename)
                continue
            if part.get_content_type() in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    text_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            text_parts.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(text_parts), attachments


def extract(raw_email: str) -> Indicators:
    """Parse a raw RFC-822 email string into :class:`Indicators`."""
    msg = message_from_string(raw_email)

    from_name, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to_addr = parseaddr(msg.get("Reply-To", ""))
    from_domain = _domain_of(from_addr)
    reply_domain = _domain_of(reply_to_addr)
    subject = msg.get("Subject", "")

    body, attachments = _body_text(msg)
    lowered = body.lower()

    # Links: both plain URLs and HTML href targets, plus text/href mismatches.
    urls = _URL_RE.findall(body)
    href_urls = _HREF_RE.findall(body)
    all_urls = list(dict.fromkeys(urls + href_urls))

    mismatched: list[str] = []
    for anchor in re.finditer(
        r'<a[^>]+href=["\']?(https?://[^"\'>\s]+)[^>]*>(.*?)</a>',
        body, re.IGNORECASE | re.DOTALL,
    ):
        href, text = anchor.group(1), anchor.group(2)
        visible = _URL_RE.search(re.sub(r"<[^>]+>", "", text))
        if visible:
            if _registrable(_host_of(visible.group(0))) != _registrable(_host_of(href)):
                mismatched.append(f"{_host_of(visible.group(0))} -> {_host_of(href)}")

    hosts = [_host_of(u) for u in all_urls]
    reg_domains = [_registrable(h) for h in hosts if h]

    return Indicators(
        from_name=from_name,
        from_address=from_addr,
        from_domain=from_domain,
        reply_to=reply_to_addr,
        subject=subject,
        reply_to_mismatch=bool(reply_domain and reply_domain != from_domain),
        urgency_hits=[w for w in URGENCY_WORDS if w in lowered],
        credential_hits=[w for w in CREDENTIAL_WORDS if w in lowered],
        urls=all_urls,
        ip_based_link=any(_IP_HOST_RE.match(u) for u in all_urls),
        shortener_link=any(d in URL_SHORTENERS for d in reg_domains),
        suspicious_tld_link=any(
            any(h.endswith(tld) for tld in SUSPICIOUS_TLDS) for h in hosts
        ),
        mismatched_link_domains=mismatched,
        risky_attachments=[
            f for f in attachments
            if any(f.lower().endswith(ext) for ext in RISKY_ATTACHMENTS)
        ],
        body_excerpt=re.sub(r"<[^>]+>", " ", body)[:1500].strip(),
    )
