import pytest

from firewall.detectors import find_emails
from firewall.findings import Kind


@pytest.mark.parametrize(
    "text, expected",
    [
        ("contact me at alice@example.com", "alice@example.com"),
        ("A.B+tag@sub.domain.co.uk wrote this", "A.B+tag@sub.domain.co.uk"),
        ("email: bob_99@test.io.", "bob_99@test.io"),  # trailing full stop excluded
    ],
)
def test_finds_email(text, expected):
    findings = find_emails(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.EMAIL
    assert findings[0].value == expected


@pytest.mark.parametrize(
    "text",
    [
        "no email here",
        "user@localhost",       # no top-level domain
        "the price is 5@10",    # not an address
        "a@b.c",                # top-level domain too short
        "follow @handle on X",  # social handle, not an email
    ],
)
def test_ignores_non_email(text):
    assert find_emails(text) == []


def test_positions_match_value_and_finds_multiple():
    text = "write to a@x.com or b@y.org"
    findings = find_emails(text)
    assert [f.value for f in findings] == ["a@x.com", "b@y.org"]
    for f in findings:
        assert text[f.start:f.end] == f.value
