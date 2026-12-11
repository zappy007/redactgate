import pytest

from firewall.detectors import find_aadhaar, verhoeff_check_digit, verhoeff_valid
from firewall.findings import Kind


def make_aadhaar(first_11: str) -> str:
    """Build a checksum-valid 12-digit test number at runtime (no real numbers stored)."""
    return first_11 + verhoeff_check_digit(first_11)


A = make_aadhaar("23456789012")
SPACED = f"{A[:4]} {A[4:8]} {A[8:]}"
DASHED = f"{A[:4]}-{A[4:8]}-{A[8:]}"


# --- the checksum itself ---------------------------------------------------
def test_verhoeff_known_example():
    # Classic published example: check digit for 236 is 3.
    assert verhoeff_check_digit("236") == "3"
    assert verhoeff_valid("2363") is True
    assert verhoeff_valid("2364") is False


def test_verhoeff_catches_adjacent_swap():
    swapped = A[:4] + A[5] + A[4] + A[6:]  # swap two neighbouring digits
    assert A[4] != A[5]                    # (they differ, so the swap is a real change)
    assert verhoeff_valid(A) is True
    assert verhoeff_valid(swapped) is False


# --- the detector ----------------------------------------------------------
@pytest.mark.parametrize(
    "text, expected",
    [
        (f"my aadhaar is {A}", A),
        (f"Aadhaar: {SPACED}.", SPACED),
        (f"id {DASHED} attached", DASHED),
    ],
    ids=["plain", "spaced", "dashed"],
)
def test_finds_aadhaar(text, expected):
    findings = find_aadhaar(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.AADHAAR
    assert findings[0].value == expected
    assert text[findings[0].start:findings[0].end] == expected


BAD_CHECKSUM = A[:-1] + str((int(A[-1]) + 1) % 10)  # change the last digit
STARTS_WITH_1 = make_aadhaar("13456789012")          # valid checksum, invalid first digit


@pytest.mark.parametrize(
    "text",
    [
        f"number {BAD_CHECKSUM}",
        f"number {STARTS_WITH_1}",
        "ref 2345678901234",        # 13 digits, no gaps: too long
        "call +91 98765 43210",     # mobile number, not Aadhaar
        "date 2026-12-10",
    ],
    ids=["bad-checksum", "starts-with-1", "13-digits", "phone", "date"],
)
def test_ignores_non_aadhaar(text):
    assert find_aadhaar(text) == []
