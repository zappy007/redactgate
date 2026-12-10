import re

from firewall.findings import Finding, Kind

# local-part @ domain . top-level-domain (2+ letters)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# (provider, pattern) pairs. Adding a provider = adding one line.
# Lengths are MINIMUMS, not exact, so small format changes don't break detection.
# Check providers' docs / gitleaks rules for current formats.
API_KEY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),             # sk-... and sk-proj-...
    ("groq", re.compile(r"\bgsk_[A-Za-z0-9]{40,}")),
    ("aws", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),          # access key IDs
    ("github", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
]


def find_emails(text: str) -> list[Finding]:
    """Return every email address in the text."""
    return [
        Finding(Kind.EMAIL, m.start(), m.end(), m.group())
        for m in EMAIL_RE.finditer(text)
    ]


def find_api_keys(text: str) -> list[Finding]:
    """Return every API key in the text, in the order they appear."""
    findings = []
    for _provider, pattern in API_KEY_PATTERNS:
        for m in pattern.finditer(text):
            findings.append(Finding(Kind.API_KEY, m.start(), m.end(), m.group()))
    findings.sort(key=lambda f: f.start)
    return findings
    # Candidates: 13–19 digits, optionally split by single spaces or dashes.
# e.g. 4111111111111111, 4111 1111 1111 1111, 4111-1111-1111-1111
CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")


def luhn_valid(number: str) -> bool:
    """Luhn checksum: True if a string of digits could be a real card number."""
    total = 0
    for i, ch in enumerate(reversed(number)):
        digit = int(ch)
        if i % 2 == 1:      # every second digit, counting from the right
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def find_credit_cards(text: str) -> list[Finding]:
    """Return card numbers that look right AND pass the Luhn check."""
    findings = []
    for m in CARD_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group())  # strip spaces and dashes
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            findings.append(Finding(Kind.CREDIT_CARD, m.start(), m.end(), m.group()))
    return findings