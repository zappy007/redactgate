"""One place that turns a firewall result into the answer a UI needs.

Both the HTTP endpoint (/v1/check) and the gRPC service (Check) call this, so the two can never disagree.
"""
import time
from dataclasses import dataclass

from firewall.pipeline import check
from firewall.policy import Action


@dataclass(frozen=True)
class DraftCheck:
    action: Action          # allow / redact / block
    kinds: list[str]        # kinds found, never the values
    preview: str | None     # the text that WOULD be sent (only when redacting)
    can_send: bool          # False when blocked: the user must edit the message
    message: str            # a short sentence the UI can show
    firewall_ms: float      # time spent inside the firewall only


def check_draft(text: str, semantic=None) -> DraftCheck:
    """Dry run: scan a draft message WITHOUT calling the LLM."""
    start = time.perf_counter()
    result = check(text, semantic=semantic)
    firewall_ms = round((time.perf_counter() - start) * 1000, 3)
    if result.action is Action.BLOCK:
        message = "This message contains a secret (such as an API key). Remove it before sending."
    elif result.action is Action.REDACT:
        message = "This message contains personal data. It can be sent with those parts hidden."
    else:
        message = "Nothing sensitive found."
    return DraftCheck(
        action=result.action,
        kinds=[str(k) for k in result.kinds],
        preview=result.safe_text if result.action is Action.REDACT else None,
        can_send=result.action is not Action.BLOCK,
        message=message,
        firewall_ms=firewall_ms,
    )
