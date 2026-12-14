from collections.abc import Iterable
from dataclasses import dataclass

from firewall.findings import Kind
from firewall.policy import Action, decide
from firewall.redact import redact
from firewall.scan import resolve_overlaps, scan


@dataclass(frozen=True)
class CheckResult:
    action: Action
    kinds: tuple[Kind, ...]
    safe_text: str | None  # what may be sent to the LLM; None when blocked


def check(text: str, regions: Iterable[str] | None = None, normalise: bool = True, semantic=None) -> CheckResult:
    """The whole firewall in one call: scan -> decide -> redact.

    Both the REST API and (later) the gRPC server call this function.
    """
    findings = scan(text, regions=regions, normalise=normalise)
    if semantic is not None:
        # The semantic layer only adds what the exact detectors missed: ignore anything overlapping an existing finding.
        extra = semantic.find(text, skip=findings)
        findings = resolve_overlaps([*findings, *extra])
    decision = decide(findings)
    if decision.action is Action.BLOCK:
        safe_text = None
    elif decision.action is Action.REDACT:
        safe_text = redact(text, findings)
    else:
        safe_text = text
    return CheckResult(decision.action, decision.kinds, safe_text)
