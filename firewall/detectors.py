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
    # --- Aadhaar -------------------------------------------------------------
# 12 digits, first digit 2-9, optionally grouped 4-4-4 with spaces or dashes.
AADHAAR_CANDIDATE_RE = re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b")

# Verhoeff checksum tables (standard published tables).
# D: multiplication table, P: permutation table, INV: inverse table.
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    """True if the last digit is a correct Verhoeff check digit for the rest."""
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(number: str) -> str:
    """Compute the check digit to append to `number` (used to build test data)."""
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def find_aadhaar(text: str) -> list[Finding]:
    """Return Aadhaar-shaped numbers that pass the Verhoeff check."""
    findings = []
    for m in AADHAAR_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group())
        if verhoeff_valid(digits):
            findings.append(Finding(Kind.AADHAAR, m.start(), m.end(), m.group()))
    return findings
    # --- PAN -----------------------------------------------------------------
# 5 letters, 4 digits, 1 letter. The 4th letter is the holder type
# (P person, C company, H HUF, F firm, A AOP, T trust, B BOI,
#  L local authority, J artificial juridical person, G government).
PAN_RE = re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b")


def find_pan(text: str) -> list[Finding]:
    """Return every PAN-shaped code (uppercase only)."""
    return [
        Finding(Kind.PAN, m.start(), m.end(), m.group())
        for m in PAN_RE.finditer(text)
    ]


# --- Phone numbers ---------------------------------------------------------
# (?<![\w+]) = "not preceded by a letter, digit, _ or +"; (?!\w) = "not followed by one".
# Used instead of \b because \b does not work before "+" or "(".
PHONE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # India: optional +91 or 0, then 10 digits starting 6-9, optionally split 5-5.
    ("india", re.compile(r"(?<![\w+])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\w)")),
    # US: optional +1, area code (bracketed or not), separators REQUIRED.
    ("us", re.compile(r"(?<![\w+])(?:\+1[ .-]?)?(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4}(?!\w)")),
    # International: + and 1-3 digit country code, then 7-14 more digits.
    ("intl", re.compile(r"(?<![\w+])\+\d{1,3}(?:[ -]?\d){7,14}(?!\w)")),
]


def find_phones(text: str) -> list[Finding]:
    """Return phone numbers; if several patterns match the same text, keep one."""
    seen: set[tuple[int, int]] = set()
    findings = []
    for _region, pattern in PHONE_PATTERNS:
        for m in pattern.finditer(text):
            if (m.start(), m.end()) not in seen:
                seen.add((m.start(), m.end()))
                findings.append(Finding(Kind.PHONE, m.start(), m.end(), m.group()))
    findings.sort(key=lambda f: f.start)
    return findings
    # --- US SSN --------------------------------------------------------------
# AAA-GG-SSSS with dashes or spaces (bare 9 digits deliberately NOT matched).
SSN_CANDIDATE_RE = re.compile(r"\b(\d{3})[- ](\d{2})[- ](\d{4})\b")


def ssn_valid(area: str, group: str, serial: str) -> bool:
    """Reject numbers the US never issues as SSNs."""
    if area == "000" or area == "666" or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def find_ssns(text: str) -> list[Finding]:
    """Return SSN-shaped numbers that pass the issuing rules."""
    findings = []
    for m in SSN_CANDIDATE_RE.finditer(text):
        area, group, serial = m.groups()
        if ssn_valid(area, group, serial):
            findings.append(Finding(Kind.SSN, m.start(), m.end(), m.group()))
    return findings


# --------------------------------------------------------------------------- keys hidden in base64
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def find_base64_keys(text: str) -> list[Finding]:
    """A key that was base64-encoded: decode each long base64-looking piece and look for a key inside."""
    import base64
    import binascii

    found = []
    for m in BASE64_RE.finditer(text):
        token = m.group(0)
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("ascii")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if find_api_keys(decoded):
            found.append(Finding(Kind.API_KEY, m.start(), m.end(), token))
    return found
