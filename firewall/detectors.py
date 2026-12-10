import re

from firewall.findings import Finding, Kind

# local-part @ domain . top-level-domain (2+ letters)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def find_emails(text: str) -> list[Finding]:
    """Return every email address in the text."""
    return [
        Finding(Kind.EMAIL, m.start(), m.end(), m.group())
        for m in EMAIL_RE.finditer(text)
    ]