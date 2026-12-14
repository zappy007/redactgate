"""Undo common disguises so the ordinary detectors can see through them.

The problem: a finding on cleaned-up text has positions in the CLEANED text, but redaction must
cut the ORIGINAL text. So every cleaned view remembers, for each of its characters, which part
of the original it came from (starts / ends). `to_original()` translates positions back.
"""
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass

from firewall.findings import Finding, Kind


@dataclass
class View:
    text: str
    starts: list[int]  # starts[i] = where character i begins in the original text
    ends: list[int]    # ends[i]   = where it ends in the original text

    @classmethod
    def of(cls, text: str) -> "View":
        return cls(text, list(range(len(text))), list(range(1, len(text) + 1)))

    def sub(self, pattern: re.Pattern, repl: Callable[[re.Match], str]) -> "View":
        """Like re.sub, but keeps the position map. Every replacement character points at the whole match."""
        out, starts, ends, pos = [], [], [], 0
        for m in pattern.finditer(self.text):
            if m.end() == m.start():
                continue
            out.append(self.text[pos:m.start()])
            starts += self.starts[pos:m.start()]
            ends += self.ends[pos:m.start()]
            new = repl(m)
            out.append(new)
            starts += [self.starts[m.start()]] * len(new)
            ends += [self.ends[m.end() - 1]] * len(new)
            pos = m.end()
        out.append(self.text[pos:])
        starts += self.starts[pos:]
        ends += self.ends[pos:]
        return View("".join(out), starts, ends)

    def map_char(self, fn: Callable[[str], str]) -> "View":
        """Change characters one-for-one (positions stay identical)."""
        return View("".join(fn(c) for c in self.text), self.starts, self.ends)

    def to_original(self, f: Finding) -> Finding:
        return Finding(f.kind, self.starts[f.start], self.ends[f.end - 1], f.value)


# ------------------------------------------------------------------ digits
DIGIT_WORDS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9",
    # Hinglish (Hindi written in English letters)
    "shunya": "0", "ek": "1", "do": "2", "teen": "3", "chaar": "4", "char": "4", "paanch": "5",
    "panch": "5", "chhah": "6", "chhe": "6", "chheh": "6", "saat": "7", "aath": "8", "nau": "9",
}
_ATOM = r"(?:\b(?:" + "|".join(sorted(DIGIT_WORDS, key=len, reverse=True)) + r")\b|\d+)"
_SEP = r"[\s\-_./|*,]*"
DIGIT_RUN_RE = re.compile(rf"(?i){_ATOM}(?:{_SEP}{_ATOM})+")
_ATOM_RE = re.compile(rf"(?i){_ATOM}")
MIN_RUN_DIGITS = 8  # a run must spell at least this many digits, so ordinary prose is left alone


def _ascii_digit_or_letter(c: str) -> str:
    d = unicodedata.decimal(c, None)
    if d is not None:
        return str(d)
    if "Ａ" <= c <= "Ｚ" or "ａ" <= c <= "ｚ":  # full-width A-Z, a-z
        return chr(ord(c) - 0xFEE0)
    return "＠" == c and "@" or c


def _collapse_run(m: re.Match) -> str:
    digits = "".join(DIGIT_WORDS.get(a.lower(), a) for a in _ATOM_RE.findall(m.group(0)))
    return digits if len(digits) >= MIN_RUN_DIGITS else m.group(0)


def digits_view(text: str) -> View | None:
    """Digits written as words, in other scripts, or with odd spacing -> plain 0-9 digits."""
    v = View.of(text).map_char(_ascii_digit_or_letter)
    v = v.sub(DIGIT_RUN_RE, _collapse_run)
    return v if v.text != text else None


# ------------------------------------------------------------------ emails
_AT = r"[\[\(\{<]\s*at\s*[\]\)\}>]"
_DOT = r"[\[\(\{<]\s*dot\s*[\]\)\}>]"
BRACKET_AT_RE = re.compile(rf"(?i)\s*{_AT}\s*")
BRACKET_DOT_RE = re.compile(rf"(?i)\s*{_DOT}\s*")
SPACED_AT_RE = re.compile(r"(?<=[\w.+-])\s+@\s+(?=\w)")
_TLDS = "com|net|org|in|co|io|edu|gov|ai|uk|us|info|biz|me|dev|app|xyz|ac"
_STOP = "the|a|an|this|that|my|your|our|his|her|its|their"
# "user at host dot tld": the ending must look like a real domain ending, and the host must not start with "the", "my"...
WORD_AT_DOT_RE = re.compile(
    rf"(?i)\b([\w.+-]+)\s+at\s+(?!(?:{_STOP})\s)((?:[\w-]+\s+dot\s+)+(?:{_TLDS}))\b")


def emails_view(text: str) -> View | None:
    """'name at example dot com', 'name[at]example[dot]com', 'name @ example.com' -> name@example.com"""
    v = View.of(text)
    v = v.sub(BRACKET_AT_RE, lambda m: "@").sub(BRACKET_DOT_RE, lambda m: ".")
    v = v.sub(SPACED_AT_RE, lambda m: "@")
    v = v.sub(WORD_AT_DOT_RE, lambda m: m.group(1) + "@" + re.sub(r"(?i)\s+dot\s+", ".", m.group(2)))
    return v if v.text != text else None


# ------------------------------------------------------------------ keys
KEY_HINT_RE = re.compile(r"sk-|gsk_|ghp_|github_pat_|AKIA|ASIA")
# Only join pieces that are each at least 6 key-like characters, so ordinary sentences are not glued together.
JOINERS_RE = re.compile(r"(?<=[A-Za-z0-9_-]{6})[\s\"'+]+(?=[A-Za-z0-9_-]{6})")


def keys_view(text: str) -> View | None:
    """A key split over lines, spaces or "a" + "b" pieces -> one piece. Only tried if a key prefix is present."""
    if not KEY_HINT_RE.search(text):
        return None
    v = View.of(text).sub(JOINERS_RE, lambda m: "")
    return v if v.text != text else None


# ------------------------------------------------------------------ PAN (letters and digits with separators)
LOOSE_PAN_RE = re.compile(r"(?i)\b(?:[a-z][\s\-_.]*){5}(?:\d[\s\-_.]*){4}[a-z]\b")
PAN_STRICT_RE = re.compile(r"[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]")


def find_loose_pan(text: str) -> list[Finding]:
    """PAN written in lowercase, spaced out or hyphenated."""
    found = []
    for m in LOOSE_PAN_RE.finditer(text):
        squeezed = re.sub(r"[\s\-_.]", "", m.group(0)).upper()
        if PAN_STRICT_RE.fullmatch(squeezed):
            found.append(Finding(Kind.PAN, m.start(), m.end(), m.group(0)))
    return found
