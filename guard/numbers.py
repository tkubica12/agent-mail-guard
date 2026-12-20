"""Validated spans, not general-purpose PII recognition."""

import re
from collections.abc import Iterator
from datetime import date


def valid_card(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or not digits.isdecimal() or len(set(digits)) == 1:
        return False
    total = 0
    for index, value in enumerate(reversed(digits)):
        n = int(value) * (2 if index % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def valid_birth_number(digits: str) -> bool:
    if len(digits) not in (9, 10) or not digits.isdecimal():
        return False
    yy, month, day = (int(digits[i:i + 2]) for i in (0, 2, 4))
    if len(digits) == 9:
        if yy > 53 or int(digits[6:]) == 0:
            return False
        year = 1900 + yy
    else:
        year = (1900 if yy >= 54 else 2000) + yy
        # Before 1985 a remainder of ten could be represented by zero.
        if int(digits) % 11 and not (
            year < 1985 and int(digits[:-1]) % 11 == 10 and int(digits[-1]) == 0
        ):
            return False
    if month > 50:
        month -= 50
    if year >= 2004 and 21 <= month <= 32:
        month -= 20
    try:
        return date(year, month, day) <= date.today()
    except ValueError:
        return False


_BIRTH = re.compile(r"(?<!\d)(\d{6})([ \t]*/[ \t]*)?(\d{3,4})(?!\d)")
_HINT = re.compile(r"\b(?:r[. /_-]?c\.?|rodn\w* (?:cislo|c\.)|birth (?:id|number))[\s:#=_.-]*$")
_OTHER = re.compile(
    r"\b(?:tel(?:efon)?|phone|mobile?|fax|kontakt|call|order|tracking|invoice|objednavk\w*|"
    r"zasilk\w*|faktur\w*|variabilni symbol|reference|ref|vs|id|psc|zip)"
    r"[\s:#=_.-]*(?:\+?\d{1,3}[\s.-]*)?$|\+\d{0,3}[\s.-]*$"
)
_RUN = re.compile(r"\d+(?:[ \t\n\r\xa0-]+\d+)*")


def number_spans(text: str, folded: str) -> Iterator[tuple[int, int]]:
    for match in _BIRTH.finditer(text):
        first, slash, last = match.groups()
        prefix = folded[max(0, match.start() - 50):match.start()]
        if not slash and not _HINT.search(prefix):
            if len(last) == 3 or _OTHER.search(prefix):
                continue
        if valid_birth_number(first + last):
            yield match.span()

    # Try windows of complete groups, so a neighbouring price or date cannot
    # suppress detection or cause a partial replacement of a longer valid PAN.
    for run in _RUN.finditer(text):
        groups = list(re.finditer(r"\d+", run.group()))
        for i, first in enumerate(groups):
            digits = ""
            for j in range(i, min(len(groups), i + 19)):
                group = groups[j]
                if len(digits) + len(group[0]) > 19:
                    break
                digits += group[0]
                if valid_card(digits):
                    yield run.start() + first.start(), run.start() + group.end()
