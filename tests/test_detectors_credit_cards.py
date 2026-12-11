import pytest

from firewall.detectors import find_credit_cards, luhn_valid
from firewall.findings import Kind

# Published test card numbers from payment providers, not real cards.


@pytest.mark.parametrize(
    "number, expected",
    [
        ("4111111111111111", True),   # Visa test number
        ("4111111111111112", False),  # last digit changed -> checksum breaks
        ("378282246310005", True),    # Amex test number (15 digits)
    ],
)
def test_luhn(number, expected):
    assert luhn_valid(number) is expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("card 4111111111111111 on file", "4111111111111111"),
        ("pay with 4111 1111 1111 1111 today", "4111 1111 1111 1111"),
        ("mc: 5555-5555-5555-4444", "5555-5555-5555-4444"),
        ("amex 3782 822463 10005", "3782 822463 10005"),
    ],
    ids=["visa-plain", "visa-spaces", "mastercard-dashes", "amex-4-6-5"],
)
def test_finds_credit_card(text, expected):
    findings = find_credit_cards(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.CREDIT_CARD
    assert findings[0].value == expected
    assert text[findings[0].start:findings[0].end] == expected


@pytest.mark.parametrize(
    "text",
    [
        "card 4111 1111 1111 1112",              # fails Luhn
        "call 555-123-4567",                     # phone: only 10 digits
        "order 123456789012",                    # 12 digits: too short
        "date 2026-12-10",                       # date
        "tracking 12345678901234567890123",      # 23 digits: too long
    ],
    ids=["fails-luhn", "phone", "too-short", "date", "too-long"],
)
def test_ignores_non_cards(text):
    assert find_credit_cards(text) == []
