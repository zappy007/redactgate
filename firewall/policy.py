from dataclasses import dataclass
from enum import StrEnum
from collections.abc import Iterable

from firewall.findings import Finding, Kind


class Action(StrEnum):
    """What the firewall does with a prompt."""
    ALLOW = "allow"    # nothing sensitive found: send as-is
    REDACT = "redact"  # personal data found: replace it, then send
    BLOCK = "block"    # secrets found: never send


# Secrets are BLOCKED, not redacted. The eval showed that a key split in two
# can be half-detected: redacting the first half would still leak the second.
BLOCK_KINDS: frozenset[Kind] = frozenset({Kind.API_KEY})


@dataclass(frozen=True)
class Decision:
    action: Action
    kinds: tuple[Kind, ...]  # each kind found, once, in alphabetical order


def decide(findings: Iterable[Finding]) -> Decision:
    """Turn findings into one action for the whole prompt."""
    kinds = tuple(sorted({f.kind for f in findings}))
    if not kinds:
        return Decision(Action.ALLOW, kinds)
    if any(kind in BLOCK_KINDS for kind in kinds):
        return Decision(Action.BLOCK, kinds)
    return Decision(Action.REDACT, kinds)
