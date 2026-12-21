"""Treat converter output as untrusted input. Only release rebuilt, screened fields."""

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request

from .approval import digest
from .azure import managed_identity_token, open_request
from .model import NotFound
from .numbers import number_spans
from .pickup import Pickup
from .sanitizer import REDACTED, assess, fold, normalize, redact
from .text import neutralize_markup

MAX_FILE = 8 * 1024 * 1024
MAX_OUTPUT = 1024 * 1024
TYPES = {
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv",
    "zip": "application/zip",
}


def filename(name, index):
    # Sanitize before splitting paths: a slash can be part of an identifier.
    clean = redact(neutralize_markup(name))[0].replace("\\", "/").split("/")[-1]
    clean = re.sub(r'[:*?"<>|\x00-\x1f\x7f]', "_", clean).strip(" .")
    if not clean or len(clean) > 180 or re.match(r"(?i)^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)", clean):
        return f"attachment-{index}"
    return clean


def kind_of(item):
    ext = normalize(item.name).rpartition(".")[2].lower()
    mime = item.content_type.partition(";")[0].strip().lower()
    if item.inline or ext not in TYPES:
        return "unsupported"
    if mime not in ("", "application/octet-stream", TYPES[ext]) and not (
            ext == "csv" and mime in ("text/plain", "application/vnd.ms-excel")
            or ext == "zip" and mime == "application/x-zip-compressed"):
        return "unsupported"
    return ext


def inventory(msg, policy, pickup):
    files = []
    if len(msg.attachments) > 100:
        raise ValueError("Too many attachments")
    for index, item in enumerate(msg.attachments, 1):
        kind = kind_of(item)
        size = len(item.content)
        key = digest([msg.id, index, item.name, item.content_type, item.inline, hashlib.sha256(item.content).hexdigest()])
        status = "available"
        if kind == "unsupported" or (kind == "zip" and not policy.attachments):
            status = "unsupported"
        elif size > min(MAX_FILE, policy.max_mb * 1024 * 1024):
            status = "limit"
        elif not size:
            status = "empty"
        files.append(dict(attachment_id=key, name=filename(pickup.mask(item.name), index), format=kind,
                          content_type=TYPES.get(kind, "application/octet-stream"), size=size, status=status))
    return files


def convert(raw, kind, member):
    url = os.environ["MAIL_CONVERTER_URL"]
    parsed = urlsplit(url)
    if (parsed.path != "/convert" or not parsed.hostname or parsed.username is not None or parsed.fragment
            or parsed.query or parsed.scheme not in ("http", "https")):
        raise ValueError("Invalid converter URL")
    if "MAIL_CONVERTER_TOKEN_FILE" in os.environ:
        if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "::1"):
            raise ValueError("Use HTTPS")
        token = Path(os.environ["MAIL_CONVERTER_TOKEN_FILE"]).read_text("ascii").strip()
        if len(token) < 32:
            raise ValueError("Missing converter credential")
    else:
        if parsed.scheme != "https":
            raise ValueError("Use HTTPS")
        token = managed_identity_token(os.environ["MAIL_CONVERTER_RESOURCE"])
    req = Request(url, data=raw, headers={"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream",
                                         "X-Document-Format": kind, "X-Member-Index": str(member)})
    with open_request(req, timeout=16) as response:
        data = response.read(MAX_OUTPUT + 1)
        if response.status != 200 or len(data) > MAX_OUTPUT:
            raise ValueError("Bad conversion")
        return json.loads(data)


def _column(col):
    letters = ""
    while col:
        col, digit = divmod(col - 1, 26)
        letters = chr(65 + digit) + letters
    return letters


def _grid(cells):
    if not isinstance(cells, list) or not 1 <= len(cells) <= 10000:
        raise ValueError("Invalid grid")
    rows = {}
    for r, c, value in cells:
        if (type(r) is not int or type(c) is not int or not 1 <= r <= 1048576 or not 1 <= c <= 16384
                or c in rows.setdefault(r, {})):
            raise ValueError("Invalid cell")
        rows[r][c] = value
    cols = sorted({c for row in rows.values() for c in row})
    if not cols or len(cols) * len(rows) > 100000:
        raise ValueError("Grid too large")
    return rows, cols


def _fields(blocks, tables):
    for block in blocks:
        if not isinstance(block, list):
            raise ValueError("Invalid block")
        tag, *args = block
        if tag == "table":
            rows, = args
            if (not isinstance(rows, list) or not rows or any(not isinstance(row, list) or not row for row in rows)
                    or len(rows) * max(map(len, rows)) > 10000):
                raise ValueError("Invalid table")
            tables.append(rows)
            for row in rows:
                yield from row
        elif tag == "sheet":
            name, cells, merges = args
            rows, cols = _grid(cells)
            if not isinstance(merges, list) or len(merges) > 500 or any(
                    not re.fullmatch(r"[A-Z]{1,3}[1-9]\d{0,6}:[A-Z]{1,3}[1-9]\d{0,6}", s) for s in merges):
                raise ValueError("Invalid merge")
            tables.append([[row.get(c, "") for c in cols] for row in rows.values()])
            yield name
            for _, _, text in cells:
                yield text
        elif tag in ("p", "page", "h1", "h2", "h3", "h4", "h5", "h6"):
            text, = args
            yield text
        else:
            raise ValueError("Invalid document block")


def _sheet(name, cells, merges, clean):
    rows, cols = _grid(cells)
    top, bottom = min(rows), max(rows)
    bounds = f"{_column(cols[0])}{top}:{_column(cols[-1])}{bottom}"
    result = dict(name=clean(name), range=bounds)
    if not merges and len(cols) == cols[-1] - cols[0] + 1 and len(rows) == bottom - top + 1 \
            and len(cells) == len(rows) * len(cols):
        result["rows"] = [[clean(rows[r][c]) for c in cols] for r in sorted(rows)]
    else:
        result.update(merges=merges, cells=[[_column(c) + str(r), clean(v)] for r, c, v in cells])
    return result


def _render(blocks, clean):
    lines, sheets = [], []
    for i, (tag, *args) in enumerate(blocks, 1):
        if tag == "sheet":
            sheets.append(_sheet(*args, clean))
        elif tag == "table":
            rows = args[0]
            width = max(len(row) for row in rows)
            for j, row in enumerate(rows):
                cells = [clean(s).replace("|", r"\|").replace("\n", " ") for s in row]
                lines.append("| " + " | ".join(cells + [""] * (width - len(row))) + " |")
                if j == 0:
                    lines.append("|" + "---|" * width)
            lines.append("")
        else:
            prefix = f"## Page {i}\n\n" if tag == "page" else "#" * int(tag[1]) + " " if tag.startswith("h") else ""
            lines.extend((prefix + clean(args[0]), ""))
    return "\n".join(lines).strip(), sheets


def _member(key, index, record, clean):
    name, size, kind = record
    if (type(size) is not int or not 0 <= size <= MAX_FILE or kind not in ("csv", "pdf", "docx", "xlsx", "unsupported")):
        raise ValueError("Invalid archive entry")
    return dict(member_id=digest([key, index]), name=filename(clean(name), index+1), size=size, format=kind,
                status="unsupported" if kind == "unsupported" else "empty" if not size else "available")


def _withheld(category):
    return dict(status="withheld", security_withheld=True, security_category=category)


def preview(guard, msg, info, item, member_id, limit):
    key, kind = info["attachment_id"], info["format"]
    if info["status"] != "available":
        return dict(status=info["status"])
    member = -1
    if member_id is not None:
        member = next((i for i in range(32) if digest([key, i]) == member_id), -1)
        if kind != "zip" or member < 0:
            raise NotFound()
    doc = convert(item.content, kind, member)
    status = doc["status"]
    if status in ("unsupported", "invalid", "limit", "no_text", "encrypted"):
        return dict(status=status)
    if status != "ok":
        raise ValueError("Invalid conversion status")
    listing = kind == "zip" and member < 0
    records = doc["members"] if kind == "zip" else []
    blocks = [] if listing else doc["blocks"]
    if (not isinstance(records, list) or not isinstance(blocks, list)
            or len(records) > 32 or len(blocks) > 2000 or not (records if listing else blocks)):
        raise ValueError("Invalid conversion")
    expected = records[member][2] if member >= 0 else kind
    allowed = {"csv": {"sheet"}, "xlsx": {"sheet"}, "pdf": {"page"}, "zip": set(),
               "docx": {"p", "table", "h1", "h2", "h3", "h4", "h5", "h6"}}
    if any(block[0] not in allowed[expected] for block in blocks):
        raise ValueError("Mismatched document format")
    tables = []
    fields = [item.name, *(entry[0] for entry in records), *_fields(blocks, tables)]
    if len(fields) > 12050 or sum(map(len, fields)) > 205000:
        return dict(status="limit")
    texts = [normalize(t) for t in fields]
    raw = " ".join(texts)
    pickup = Pickup([msg.subject, msg.text, msg.snippet, msg.sender, msg.sender_name, msg.to, msg.cc, *msg.labels,
                     *msg.alternatives, *(a.name for a in msg.attachments),
                     *texts, *(" | ".join(row) for grid in tables for row in grid)], tables)
    decision = assess(text=raw, deny=guard.policy.deny, pickup=pickup)
    if decision.withheld:
        return _withheld(decision.category)
    # A number can straddle several cells or pages. Mask every field it crosses.
    spans = iter(sorted(number_spans(raw, fold(raw))))
    span = next(spans, None)
    offset, masked = 0, set()
    for value, text in zip(fields, texts):
        end = offset + len(text)
        while span and span[0] < end:
            if span[0] < offset or span[1] > end:
                masked.add(value)
            if span[1] > end:
                break
            span = next(spans, None)
        offset = end + 1

    def clean(value):
        if value in masked:
            return REDACTED
        return redact(pickup.mask(neutralize_markup(normalize(value))), pickup=pickup)[0]

    result = dict(status="ok", format=kind, name=filename(clean(info["name"]), 1))
    if pickup.active:
        result["pickup_note"] = pickup.note
    if listing:
        result["members"] = [_member(key, i, entry, clean) for i, entry in enumerate(records)]
    elif member >= 0:
        result["member"] = _member(key, member, records[member], clean)
    markdown, sheets = _render(blocks, clean)
    visible = [result["name"], *(clean(t) for t in fields), markdown]
    decision = assess(text="\n".join(visible), deny=guard.policy.deny, pickup=pickup)
    if not decision.withheld:
        decision = guard._inspect(visible)
    if decision.withheld:
        return _withheld(decision.category)
    if listing:
        if sum(len(entry["name"]) for entry in result["members"]) > limit:
            return dict(status="limit")
        return result
    if sheets:
        remaining = limit
        result.update(sheets=[], truncated=False)
        for sheet in sheets:
            field = "cells" if "cells" in sheet else "rows"
            values = sheet.pop(field)
            remaining -= len(json.dumps(sheet, ensure_ascii=False))
            sheet[field] = []
            for row in values:
                remaining -= len(json.dumps(row, ensure_ascii=False))
                if remaining < 0:
                    result["truncated"] = True
                    break
                sheet[field].append(row)
            if sheet[field]:
                result["sheets"].append(sheet)
            if result["truncated"]:
                break
        if not result["sheets"]:
            return dict(status="limit")
    elif markdown:
        result.update(markdown=markdown[:limit], truncated=len(markdown) > limit)
    else:
        return dict(status="no_text")
    return result
