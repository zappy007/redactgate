from dataclasses import dataclass, field
from enum import StrEnum


class Kind(StrEnum):
    """The types of sensitive data the firewall can detect."""
    EMAIL = "EMAIL"
    API_KEY = "API_KEY"
    CREDIT_CARD = "CREDIT_CARD"
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    PHONE = "PHONE"
    SSN = "SSN"


@dataclass(frozen=True)
class Finding:
    """One piece of sensitive data found in a text."""
    kind: Kind
    start: int  # index of the first character
    end: int    # index just after the last character, like Python slicing
    value: str = field(repr=False)  # the matched text; hidden when printed
