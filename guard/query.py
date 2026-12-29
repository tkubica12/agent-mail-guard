"""A bounded Gmail-like search subset, compiled to read-only IMAP criteria."""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .model import UserError

HEADERS = {"FROM", "TO", "CC", "BCC", "SUBJECT"}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
TOKEN = re.compile(r'(-?)(?:([a-z_]+):)?(?:"([^"]+)"|\(([^()]+)\)|([^\s"()]+))(?=\s|$)', re.I)


def quote(value: str) -> str:
    if re.search(r"[\x00-\x1f\x7f]", value):
        raise UserError()
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass
class Query:
    keys: list = field(default_factory=list)
    folders: list[str] = field(default_factory=list)
    anywhere: bool = False
    has_attachment: bool = False
    filenames: list[tuple[bool, tuple[str, ...]]] = field(default_factory=list)


def _date(op: str, value: str) -> str:
    if op.endswith("_than"):
        match = re.fullmatch(r"(\d{1,5})([dmy])", value.lower())
        if not match:
            raise UserError()
        days = int(match[1]) * {"d": 1, "m": 30, "y": 365}[match[2]]
        try:
            date = datetime.now(timezone.utc) - timedelta(days=days)
        except OverflowError:
            raise UserError() from None
    else:
        for fmt in ("%Y/%m/%d", "%Y-%m-%d", "%d.%m.%Y"):
            try:
                date = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        else:
            raise UserError()
    key = "SINCE" if op in ("after", "newer_than") else "BEFORE"
    return f"{key} {date.day:02d}-{MONTHS[date.month - 1]}-{date.year:04d}"


def _key(op: str, value: str):
    if not op or op.upper() in HEADERS:
        return ("term", op.upper() or "TEXT", value)
    if op in ("before", "after", "newer_than", "older_than"):
        return _date(op, value)
    if op in ("larger", "smaller"):
        match = re.fullmatch(r"(\d{1,10})([km]?)", value.lower())
        if match:
            size = int(match[1]) * {"": 1, "k": 1024, "m": 1048576}[match[2]]
            return f"{op.upper()} {size}"
    if op == "is":
        flags = {"read": "SEEN", "unread": "UNSEEN", "starred": "FLAGGED", "flagged": "FLAGGED", "important": "FLAGGED"}
        if value.lower() in flags:
            return flags[value.lower()]
    raise UserError()


def _parse(text: str, depth: int = 0, used: int = 0) -> tuple[Query, int]:
    quote(text)
    text = text.strip()
    query = Query()
    pending_or = False
    pending_and = False
    has_term = False
    pos = 0
    count = used
    while pos < len(text):
        match = TOKEN.match(text, pos)
        if not match:
            raise UserError()
        neg, op, quoted, group, bare = match.groups()
        pos = match.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
        op = (op or "").lower()
        if not op and not neg and quoted is None and group is None and bare in ("OR", "|"):
            if not query.keys or pending_or or pending_and:
                raise UserError()
            pending_or = True
            continue
        if not op and not neg and quoted is None and group is None and bare == "AND":
            if not has_term or pending_or or pending_and:
                raise UserError()
            pending_and = True
            continue
        if not op and group is not None:
            if depth >= 1:
                raise UserError()
            sub, count = _parse(group, depth + 1, count)
            if not sub.keys or sub.folders or sub.anywhere or sub.has_attachment or sub.filenames:
                raise UserError()
            key = sub.keys[0] if len(sub.keys) == 1 else ("and", *sub.keys)
            if neg:
                key = ("not", key)
            if pending_or:
                key = ("or", query.keys.pop(), key)
                pending_or = False
            query.keys.append(key)
            pending_and = False
            has_term = True
            continue
        values = re.split(r"\s+OR\s+|\s*\|\s*", group) if group else [quoted or bare]
        count += len(values)
        if count > 64 or not all(values):
            raise UserError()
        if op in ("in", "label", "has"):
            if neg or pending_or:
                raise UserError()
            for value in values:
                if op == "has":
                    if value.lower() not in ("attachment", "attachments"):
                        raise UserError()
                    query.has_attachment = True
                elif value.lower() in ("anywhere", "all"):
                    query.anywhere = True
                else:
                    query.folders.append(value)
            pending_and = False
            has_term = True
            continue
        if op == "filename":
            if pending_or:
                raise UserError()
            cleaned = tuple(v.strip('"') for v in values)
            if not all(cleaned):
                raise UserError()
            query.filenames.append((bool(neg), cleaned))
            pending_and = False
            has_term = True
            continue
        key = _key(op, values[0].strip('"'))
        for value in values[1:]:
            key = ("or", key, _key(op, value.strip('"')))
        if neg:
            key = ("not", key)
        if pending_or:
            key = ("or", query.keys.pop(), key)
            pending_or = False
        pending_and = False
        has_term = True
        query.keys.append(key)
    if pending_or or pending_and:
        raise UserError()
    return query, count


def parse_query(text: str) -> Query:
    return _parse(text, 0, 0)[0]


def render(key) -> str | None:
    if isinstance(key, str):
        return key
    if key[0] == "term":
        return f"{key[1]} {quote(key[2])}" if key[2].isascii() else None
    operands = [render(child) for child in key[1:]]
    if None in operands:
        return None
    if key[0] == "and":
        return " ".join(f"({value})" if value.startswith(("OR ", "NOT ")) else value for value in operands)
    return key[0].upper() + "".join(f" ({value})" for value in operands)
