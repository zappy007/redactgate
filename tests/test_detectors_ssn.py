import pytest

from firewall.detectors import find_ssns
from firewall.findings import Kind

# Made-up numbers in the valid range; not real people's SSNs.


@pytest.mark.parametrize(
    "text, expected",
    [
        ("my SSN is 123-45-6789", "123-45-6789"),
        ("ssn: 234 56 7890.", "234 56 7890"),
        ("form says 772-10-4321 on line 2", "772-10-4321"),
    ],
    ids=["dashed", "spaced", "in-sentence"],
)
def test_finds_ssn(text, expected):
    findings = find_ssns(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.SSN
    assert findings[0].value == expected
    assert text[findings[0].start:findings[0].end] == expected


@pytest.mark.parametrize(
    "text",
    [
        "ssn 000-45-6789",        # area 000 never issued
        "ssn 666-45-6789",        # area 666 never issued
        "ssn 912-45-6789",        # area 9xx never issued
        "ssn 123-00-6789",        # group 00 never issued
        "ssn 123-45-0000",        # serial 0000 never issued
        "id 123456789",           # bare 9 digits: deliberately not matched
        "call 555-012-3456",      # US phone shape (3-3-4)
        "date 2026-12-10",        # date shape (4-2-2)
    ],
    ids=["area-000", "area-666", "area-9xx", "group-00", "serial-0000",
         "bare-9-digits", "us-phone", "date"],
)
def test_ignores_non_ssn(text):
    assert find_ssns(text) == []
