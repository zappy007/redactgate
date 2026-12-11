import pytest

from firewall.detectors import PHONE_PATTERNS, find_pan, find_phones
from firewall.findings import Kind


# --- PAN -------------------------------------------------------------------
@pytest.mark.parametrize(
    "text, expected",
    [
        ("my PAN is ABCPE1234F", "ABCPE1234F"),        # P = person
        ("company PAN: AAACX9876K.", "AAACX9876K"),    # C = company
        ("pan=XYZHB0001Z", "XYZHB0001Z"),              # H = HUF
    ],
    ids=["person", "company", "huf"],
)
def test_finds_pan(text, expected):
    findings = find_pan(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.PAN
    assert findings[0].value == expected


@pytest.mark.parametrize(
    "text",
    [
        "code ABCXE1234F",        # X is not a valid holder type
        "abcpe1234f",             # lowercase: deliberately not matched
        "ABCPE12345F",            # 5 digits: wrong shape
        "MYPANABCPE1234F",        # glued to other letters
    ],
    ids=["bad-holder-type", "lowercase", "wrong-shape", "inside-word"],
)
def test_ignores_non_pan(text):
    assert find_pan(text) == []


# --- Phones ----------------------------------------------------------------
@pytest.mark.parametrize(
    "text, expected",
    [
        ("call 98765 43210", "98765 43210"),
        ("mobile:9876543210", "9876543210"),
        ("whatsapp +91 98765 43210 now", "+91 98765 43210"),
        ("landline style 098765-43210", "098765-43210"),
        ("US office (555) 012-3456", "(555) 012-3456"),
        ("fax 555.012.3456", "555.012.3456"),
        ("call +1 555-012-3456", "+1 555-012-3456"),
        ("London +44 20 7946 0958", "+44 20 7946 0958"),
    ],
    ids=["in-spaced", "in-plain", "in-plus91", "in-leading-0",
         "us-brackets", "us-dots", "us-plus1", "intl-uk"],
)
def test_finds_phone(text, expected):
    findings = find_phones(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.PHONE
    assert findings[0].value == expected
    assert text[findings[0].start:findings[0].end] == expected


@pytest.mark.parametrize("number", ["+91 98765 43210", "+1 555-012-3456"])
def test_number_matched_by_two_patterns_reported_once(number):
    # +91 ... matches the India AND international patterns;
    # +1 ...  matches the US AND international patterns.
    matching = [name for name, pat in PHONE_PATTERNS if pat.fullmatch(number)]
    assert len(matching) == 2              # proves the overlap really exists
    assert len(find_phones(number)) == 1   # ...but we report it only once


@pytest.mark.parametrize(
    "text",
    [
        "id 5123456789",              # bare 10 digits starting 5: not Indian, no US separators
        "date 2026-12-10",
        "price 1,234.56",
        "version 1.2.3",
        "card 4111 1111 1111 1111",
        "order 98765432101234",       # 14 digits, no gaps: not a phone
    ],
    ids=["bare-10-start-5", "date", "price", "version", "card", "long-id"],
)
def test_ignores_non_phone(text):
    assert find_phones(text) == []
