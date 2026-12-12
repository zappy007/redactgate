"""Leak check: after the firewall runs, can a sensitive value still be read in the text sent to the LLM?

A prompt that is BLOCKED never reaches the LLM, so it cannot leak.
For ALLOW / REDACT we look at safe_text, the text that WOULD be sent.

Comparison is done on a "normalised" form (lowercase letters and digits only, with
Devanagari / full-width digits turned into 0-9), so a value cannot hide behind spaces,
dashes or other digit scripts.

  full leak     the whole value (as written in the prompt, or its raw form) is still readable
  partial leak  more than half of its characters are still readable in one run
"""
import unicodedata

PARTIAL_SKIP_KINDS = {"EMAIL"}  # a name inside an email can legitimately appear elsewhere in the prompt


def normalise(text: str) -> str:
    out = []
    for ch in text:
        digit = unicodedata.decimal(ch, None)
        if digit is not None:
            out.append(str(digit))
        elif ch.isalnum():
            out.append(ch.lower())
    return "".join(out)


def value_leak(value: dict, safe_text: str) -> str | None:
    """Return "full", "partial" or None for one sensitive value."""
    safe = normalise(safe_text)
    raw, shown = normalise(value["raw"]), normalise(value["shown"])
    if (raw and raw in safe) or (shown and shown in safe):
        return "full"
    if value["kind"] in PARTIAL_SKIP_KINDS or not raw:
        return None
    window = max(6, len(raw) // 2 + 1)
    if len(raw) >= window and any(raw[i:i + window] in safe for i in range(len(raw) - window + 1)):
        return "partial"
    return None


def prompt_leak(values: list[dict], safe_text: str | None) -> str | None:
    """Worst leak across all values in a prompt; blocked prompts (safe_text None) never leak."""
    if safe_text is None:
        return None
    found = {value_leak(v, safe_text) for v in values}
    return "full" if "full" in found else "partial" if "partial" in found else None
