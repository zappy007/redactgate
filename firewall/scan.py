import os
from collections.abc import Callable, Iterable

from firewall.detectors import (
    find_aadhaar,
    find_api_keys,
    find_base64_keys,
    find_credit_cards,
    find_emails,
    find_pan,
    find_phones,
    find_ssns,
)
from firewall.findings import Finding
from firewall.normalise import digits_view, emails_view, find_loose_pan, keys_view

# A detector is any function that takes text and returns a list of findings.
Detector = Callable[[str], list[Finding]]

# Run for every deployment.
GLOBAL_DETECTORS: list[Detector] = [find_emails, find_api_keys, find_credit_cards, find_phones]

# Run only when that region is switched on.
REGIONAL_DETECTORS: dict[str, list[Detector]] = {
    "IN": [find_aadhaar, find_pan],
    "US": [find_ssns],
}

DEFAULT_REGIONS = "IN,US"


def parse_regions(raw: str) -> frozenset[str]:
    """Turn 'in, US' into {'IN', 'US'}; reject unknown regions loudly."""
    regions = frozenset(part.strip().upper() for part in raw.split(",") if part.strip())
    unknown = regions - REGIONAL_DETECTORS.keys()
    if unknown:
        raise ValueError(f"Unknown region(s): {sorted(unknown)}. Known: {sorted(REGIONAL_DETECTORS)}")
    return regions


def regions_from_env() -> frozenset[str]:
    """Read FIREWALL_REGIONS (default 'IN,US')."""
    return parse_regions(os.environ.get("FIREWALL_REGIONS", DEFAULT_REGIONS))


def resolve_overlaps(findings: Iterable[Finding]) -> list[Finding]:
    """When findings overlap, keep the longest one. Result is in text order."""
    by_length = sorted(findings, key=lambda f: (-(f.end - f.start), f.start))
    kept: list[Finding] = []
    for f in by_length:
        overlaps = any(f.start < k.end and k.start < f.end for k in kept)
        if not overlaps:
            kept.append(f)
    kept.sort(key=lambda f: f.start)
    return kept


# Which detectors run on which cleaned-up view of the text.
DIGIT_VIEW_DETECTORS = {find_credit_cards, find_phones, find_aadhaar, find_ssns}


def scan_disguised(text: str, detectors: list[Detector]) -> list[Finding]:
    """Look for data hiding behind spelled digits, other scripts, 'at/dot' emails, split keys or base64."""
    found: list[Finding] = []

    def run(view, subset):
        if view is None:
            return
        for detect in detectors:
            if detect in subset:
                found.extend(view.to_original(f) for f in detect(view.text))

    run(digits_view(text), DIGIT_VIEW_DETECTORS)
    run(emails_view(text), {find_emails})
    run(keys_view(text), {find_api_keys})
    if find_api_keys in detectors:
        found.extend(find_base64_keys(text))
    if any(d is find_pan for d in detectors):
        found.extend(find_loose_pan(text))
    return found


def scan(text: str, regions: Iterable[str] | None = None, normalise: bool = True) -> list[Finding]:
    """Run every relevant detector on the text and return non-overlapping findings."""
    if regions is None:
        active_regions = regions_from_env()
    else:
        active_regions = parse_regions(",".join(regions))

    detectors = list(GLOBAL_DETECTORS)
    for region in sorted(active_regions):
        detectors.extend(REGIONAL_DETECTORS[region])

    findings: list[Finding] = []
    for detect in detectors:
        findings.extend(detect(text))
    if normalise:
        findings.extend(scan_disguised(text, detectors))
    return resolve_overlaps(findings)
