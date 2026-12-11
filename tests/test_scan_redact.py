import pytest

from firewall.detectors import luhn_valid, verhoeff_check_digit
from firewall.findings import Finding, Kind
from firewall.redact import redact
from firewall.scan import parse_regions, regions_from_env, resolve_overlaps, scan

# Test values built at runtime (same approach as the detector tests).
AADHAAR = "23456789012" + verhoeff_check_digit("23456789012")
GITHUB_KEY = "ghp_" + "a" * 36


# --- the full pipeline on a realistic prompt --------------------------------
def test_scan_and_redact_realistic_prompt():
    prompt = (
        f"Hi, I'm Asha. Aadhaar {AADHAAR}, PAN ABCPE1234F, "
        f"mobile +91 98765 43210, email asha@example.com. "
        f"Card 4111 1111 1111 1111. Also my token {GITHUB_KEY} - why does login fail?"
    )
    findings = scan(prompt, regions={"IN", "US"})

    assert [f.kind for f in findings] == [
        Kind.AADHAAR, Kind.PAN, Kind.PHONE, Kind.EMAIL, Kind.CREDIT_CARD, Kind.API_KEY,
    ]
    assert redact(prompt, findings) == (
        "Hi, I'm Asha. Aadhaar [AADHAAR], PAN [PAN], "
        "mobile [PHONE], email [EMAIL]. "
        "Card [CREDIT_CARD]. Also my token [API_KEY] - why does login fail?"
    )


def test_clean_text_is_untouched():
    text = "How do I reverse a list in Python?"
    findings = scan(text, regions={"IN", "US"})
    assert findings == []
    assert redact(text, findings) == text


# --- region switch -----------------------------------------------------------
def test_india_only_skips_ssn():
    text = "ssn 123-45-6789 and PAN ABCPE1234F"
    kinds = [f.kind for f in scan(text, regions={"IN"})]
    assert kinds == [Kind.PAN]


def test_us_only_skips_aadhaar_and_pan():
    text = f"aadhaar {AADHAAR}, PAN ABCPE1234F, ssn 123-45-6789"
    kinds = [f.kind for f in scan(text, regions={"US"})]
    assert kinds == [Kind.SSN]


def test_global_detectors_run_with_no_regions():
    kinds = [f.kind for f in scan("mail a@x.com, ssn 123-45-6789", regions=set())]
    assert kinds == [Kind.EMAIL]


# --- reading FIREWALL_REGIONS ---------------------------------------------------
def test_parse_regions_is_forgiving_about_case_and_spaces():
    assert parse_regions(" in , Us ") == {"IN", "US"}


def test_parse_regions_rejects_unknown():
    with pytest.raises(ValueError):
        parse_regions("IN,XX")


def test_regions_default_when_env_unset(monkeypatch):
    monkeypatch.delenv("FIREWALL_REGIONS", raising=False)
    assert regions_from_env() == {"IN", "US"}


def test_scan_reads_env_when_regions_not_given(monkeypatch):
    monkeypatch.setenv("FIREWALL_REGIONS", "IN")
    kinds = [f.kind for f in scan("ssn 123-45-6789")]
    assert kinds == []  # SSN detector is off for an India-only deployment


# --- overlap resolution --------------------------------------------------------
def _f(start, end, kind=Kind.PHONE):
    return Finding(kind, start, end, "x" * (end - start))


@pytest.mark.parametrize(
    "findings, expected_spans",
    [
        ([_f(0, 10), _f(5, 8)], [(0, 10)]),            # one inside the other: keep outer
        ([_f(0, 5), _f(3, 12)], [(3, 12)]),            # partial overlap: keep longer
        ([_f(0, 5), _f(10, 15)], [(0, 5), (10, 15)]),  # apart: keep both
        ([_f(0, 5), _f(5, 9)], [(0, 5), (5, 9)]),      # touching is not overlapping
    ],
    ids=["nested", "partial", "separate", "touching"],
)
def test_resolve_overlaps(findings, expected_spans):
    assert [(f.start, f.end) for f in resolve_overlaps(findings)] == expected_spans


def test_real_overlap_card_containing_valid_aadhaar():
    # Build a card whose FIRST 12 digits also pass the Aadhaar (Verhoeff) check.
    first_12 = "41111111111" + verhoeff_check_digit("41111111111")
    start_16 = first_12 + "111"
    last = next(d for d in "0123456789" if luhn_valid(start_16 + d))
    card = start_16 + last
    spaced = " ".join(card[i:i + 4] for i in range(0, 16, 4))

    findings = scan(f"card {spaced}", regions={"IN"})
    assert [f.kind for f in findings] == [Kind.CREDIT_CARD]  # longer match wins


# --- redaction ---------------------------------------------------------------------
def test_redact_multiple_keeps_surrounding_text():
    text = "write to a@x.com or b@y.org today"
    assert redact(text, scan(text, regions=set())) == "write to [EMAIL] or [EMAIL] today"


def test_redact_with_no_findings_returns_same_text():
    assert redact("nothing here", []) == "nothing here"
