from collections.abc import Iterable

from firewall.findings import Finding


def redact(text: str, findings: Iterable[Finding]) -> str:
    """Replace each finding with a label like [EMAIL].

    Expects non-overlapping findings (scan() guarantees this).
    Works from the END of the text backwards, so replacing one finding
    never shifts the start/end positions of the findings still to do.
    """
    result = text
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        result = result[:f.start] + f"[{f.kind}]" + result[f.end:]
    return result
