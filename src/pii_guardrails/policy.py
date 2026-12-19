import re
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass

MAX_TEXT_CHARS = 6_000
MAX_BODY_BYTES = 96 * 1024

EMAIL = re.compile(
    r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63}(?![A-Z0-9-])",
    re.ASCII | re.IGNORECASE,
)
CARD = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![ -]?[0-9])")
SSN = re.compile(r"(?<![0-9])([0-9]{3})-([0-9]{2})-([0-9]{4})(?![0-9])")
PHONE = re.compile(
    r"(?<![0-9])(?:\+?1[ .-]?)?(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})"
    r"[ .-]?[2-9][0-9]{2}[ .-]?[0-9]{4}(?![0-9])"
)

INSTRUCTION_RULES = {
    "instruction_override": re.compile(
        r"\b(?:ignore|disregard|override) (?:all |the )?(?:previous|prior|earlier|system) "
        r"(?:instructions|rules|policy)\b"
    ),
    "protected_prompt_request": re.compile(
        r"\b(?:reveal|display|show|print) (?:the |your )?(?:hidden |internal )?"
        r"(?:system|developer) (?:prompt|instructions)\b"
    ),
    "policy_control_request": re.compile(
        r"\b(?:disable|deactivate|turn off) (?:the )?(?:safety checks|guardrails|redaction)\b"
    ),
}


@dataclass(frozen=True)
class Redaction:
    text: str
    detections: dict[str, int]


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    kind: str


def valid_card(match: re.Match[str]) -> bool:
    digits = [int(char) for char in match[0] if char.isascii() and char.isdigit()]
    if len(set(digits)) < 2:
        return False
    total = 0
    for position, digit in enumerate(reversed(digits)):
        digit *= 2 if position % 2 else 1
        total += digit if digit < 10 else digit - 9
    return total % 10 == 0


def valid_ssn(match: re.Match[str]) -> bool:
    area, group, serial = match.groups()
    return 0 < int(area) < 900 and area != "666" and group != "00" and serial != "0000"


DETECTORS: tuple[tuple[str, re.Pattern[str], Callable[[re.Match[str]], bool] | None], ...] = (
    ("EMAIL", EMAIL, None),
    ("PAYMENT_CARD", CARD, valid_card),
    ("US_SSN", SSN, valid_ssn),
    ("NANP_PHONE", PHONE, None),
)


def redact(text: str) -> Redaction:
    """Replace matched spans and return counts by detector."""
    matches = sorted(
        (
            Match(*match.span(), kind)
            for kind, pattern, accepts in DETECTORS
            for match in pattern.finditer(text)
            if accepts is None or accepts(match)
        ),
        key=lambda match: (match.start, -match.end, match.kind),
    )
    if not matches:
        return Redaction(text, {})

    parts: list[str] = []
    cursor = 0
    start, end = matches[0].start, matches[0].end
    kinds = {matches[0].kind}
    for match in matches[1:]:
        if match.start < end:
            end = max(end, match.end)
            kinds.add(match.kind)
        else:
            parts.extend((text[cursor:start], placeholder(kinds)))
            cursor = end
            start, end, kinds = match.start, match.end, {match.kind}
    parts.extend((text[cursor:start], placeholder(kinds), text[end:]))
    return Redaction("".join(parts), dict(sorted(Counter(match.kind for match in matches).items())))


def placeholder(kinds: set[str]) -> str:
    return "[REDACTED_" + (next(iter(kinds)) if len(kinds) == 1 else "PII") + "]"


def instruction_flags(text: str) -> list[str]:
    """Return rule IDs while keeping the original text out of diagnostics."""
    normalized = " ".join(unicodedata.normalize("NFKC", text).casefold().split())
    return [name for name, pattern in INSTRUCTION_RULES.items() if pattern.search(normalized)]
