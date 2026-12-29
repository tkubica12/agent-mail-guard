"""TLS IMAP, EXAMINE only, never mark messages seen."""

import base64
import hashlib
import imaplib
import os
import re
import ssl
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email import message_from_bytes, policy
from email.parser import BytesHeaderParser
from email.utils import parseaddr
from functools import partial

from .azure import key_vault_secret
from .model import Attachment, DeferredPart, Message, NotFound, SearchPage, StaleCursor, SyncPage, SyncUnavailable, UserError
from .query import HEADERS, MONTHS, Query, parse_query, quote, render
from .sanitizer import fold
from .text import html_text

MAX_BYTES = 40 * 1024 * 1024
SKIP = {"spam", "junk", "trash", "kos", "bin", "deleted", "deleted items", "deleted messages",
        "odstranene", "smazane", "nevyzadana posta"}
INFO = "(UID INTERNALDATE RFC822.SIZE FLAGS)"
BODY = "(UID BODY.PEEK[])"
STRUCTURE = "(UID EMAILID BODYSTRUCTURE)"
HEADER = "(UID EMAILID BODY.PEEK[HEADER])"
SECTIONS = {i: f"(UID EMAILID BODY.PEEK[{i}])" for i in range(1, 10)}
MIME = {1: "(UID EMAILID BODY.PEEK[1.MIME])"}
MIME.update({i: f"(UID EMAILID BODY.PEEK[{i}.MIME] BINARY.SIZE[{i}])" for i in range(2, 10)})
ALLOWED_FETCH = {INFO, BODY, STRUCTURE, HEADER, *SECTIONS.values(), *MIME.values()}
ALLOWED_FETCH.update(f"(UID BODY.PEEK[HEADER.FIELDS ({field})])" for field in HEADERS)


class ReadOnlyIMAP(imaplib.IMAP4_SSL):
    def _command(self, name, *args):
        if name not in {"CAPABILITY", "LOGIN", "LOGOUT", "LIST", "EXAMINE", "UID", "NOOP"}:
            raise self.error("Read-only IMAP")
        if any(re.search(rb"[\x00\r\n]", a if isinstance(a, bytes) else str(a).encode()) for a in args):
            raise self.error("Invalid argument")
        if name == "UID" and not (args and args[0] == "SEARCH"):
            if not (len(args) == 3 and args[0] == "FETCH" and args[2] in ALLOWED_FETCH
                    and re.fullmatch(r"[0-9]+(?:,[0-9]+)*", args[1])):
                raise self.error("Read-only UID command")
        return super()._command(name, *args)


def _label(raw: str) -> str:
    def decode(match):
        value = match[1].replace(",", "/")
        if not value:
            return "&"
        return base64.b64decode(value + "=" * (-len(value) % 4)).decode("utf-16-be")
    return re.sub(r"&([A-Za-z0-9+,]*)-", decode, raw)


def _encode_id(folder: str, generation: int, uid: int) -> str:
    name = base64.urlsafe_b64encode(folder.encode()).decode().rstrip("=")
    return f"{name}.{generation}.{uid}"


def _decode_id(value: str) -> tuple[str, int, int]:
    try:
        name, generation, uid = value.split(".")
        folder = base64.b64decode(name + "=" * (-len(name) % 4), altchars=b"-_", validate=True).decode()
        quote(folder)
        if not folder or not 0 < int(uid) < 2**32 or not 0 < int(generation) < 2**32:
            raise UserError()
        return folder, int(generation), int(uid)
    except ValueError:
        raise UserError() from None


def _ok(result):
    status, data = result
    if status != "OK":
        raise RuntimeError("IMAP operation failed")
    return data


def _folders(client, query: Query):
    for entry in _ok(client.list('""', '"*"')):
        line, literal = entry if isinstance(entry, tuple) else (entry, None)
        if not line:
            continue
        match = re.match(rb'\(([^)]*)\)\s+(?:"(?:[^"\\]|\\.)*"|NIL)\s+(.+)$', line)
        if not match:
            continue
        flags = set(match[1].decode().lower().split())
        if flags & {"\\noselect", "\\nonexistent"}:
            continue
        raw = (literal or match[2]).decode()
        if literal is None and raw.startswith('"'):
            raw = re.sub(r'\\(["\\])', r"\1", raw[1:-1])
        label = fold(_label(raw))
        if query.folders:
            sent = "\\sent" in flags or "odeslan" in label
            if not any(fold(w) in label or (fold(w) == "sent" and sent) for w in query.folders):
                continue
        elif not query.anywhere and (flags & {"\\junk", "\\trash"} or label in SKIP):
            continue
        yield raw


def _examine(client, folder: str) -> int:
    if client.select(quote(folder), readonly=True)[0] != "OK":
        raise NotFound()
    generation = client.response("UIDVALIDITY")[1][0]
    if not generation:
        raise RuntimeError("UIDVALIDITY required")
    return int(generation)


def _fetch(client, uids, items: str):
    for i in range(0, len(uids), 300):
        batch = uids[i:i + 300]
        parts = iter(_ok(client.uid("FETCH", ",".join(map(str, batch)), items)))
        for part in parts:
            if not part:
                continue
            if isinstance(part, tuple):
                meta, raw = part
                meta += next(parts)
            else:
                meta, raw = part, None
            uid = re.search(rb"\bUID (\d+)", meta)
            if uid and int(uid[1]) in batch:
                yield int(uid[1]), meta, raw


def _search(client, *args, literal=None):
    if literal is not None:
        client.literal = literal.encode()
    return set(map(int, (_ok(client.uid("SEARCH", *args))[0] or b"").split()))


def _evaluate(client, key, cache):
    criteria = render(key)
    if criteria:
        return _search(client, criteria)
    if key[0] == "or":
        return _evaluate(client, key[1], cache) | _evaluate(client, key[2], cache)
    if key[0] == "and":
        result = _evaluate(client, key[1], cache)
        for child in key[2:]:
            result &= _evaluate(client, child, cache)
        return result
    if key[0] == "not":
        if "all" not in cache:
            cache["all"] = _search(client, "ALL")
        return cache["all"] - _evaluate(client, key[1], cache)
    _, field, value = key
    found = _search(client, "CHARSET", "UTF-8", field, literal=value)
    if field not in HEADERS:
        return found
    # Some servers only match encoded headers through TEXT (not SUBJECT, etc.).
    found |= _search(client, "CHARSET", "UTF-8", "TEXT", literal=value)
    matches = set()
    for uid, _, raw in _fetch(client, sorted(found), f"(UID BODY.PEEK[HEADER.FIELDS ({field})])"):
        headers = message_from_bytes(raw, policy=policy.default)
        if any(fold(value) in fold(str(v)) for v in headers.get_all(field, [])):
            matches.add(uid)
    return matches


def _matches(client, query):
    plain, other = [], []
    for key in query.keys:
        criteria = render(key)
        if criteria:
            plain.append(criteria)
        else:
            other.append(key)
    result = _search(client, " ".join(plain) or "ALL") if plain or not other else None
    cache = {}
    for key in other:
        found = _evaluate(client, key, cache)
        result = found if result is None else result & found
    return result


def _info(client, uids):
    for uid, meta, _ in _fetch(client, uids, INFO):
        size = re.search(rb"RFC822\.SIZE (\d+)", meta)
        stamp = re.search(rb'INTERNALDATE "([^"]+)"', meta)
        if not size or not stamp:
            raise RuntimeError("Incomplete IMAP metadata")
        when = datetime.strptime(stamp[1].decode().strip(), "%d-%b-%Y %H:%M:%S %z")
        yield when.astimezone(timezone.utc), uid, int(size[1]), b"\\seen" not in meta.lower()


def _parse(msg: Message, raw: bytes, export: bool):
    mail = message_from_bytes(raw, policy=policy.default)
    for field, header in (("sender", "From"), ("to", "To"), ("cc", "Cc"), ("subject", "Subject")):
        if header in mail:
            setattr(msg, field, str(mail[header]))
    msg.sender_name = parseaddr(msg.sender)[0] or None
    plain, html = [], []

    def visit(part):
        mime = part.get_content_type()
        filename = part.get_filename()
        attached = part.get_content_disposition() == "attachment"
        if filename or attached or mime.startswith("message/") or not mime.startswith(("text/", "multipart/")):
            content = part.get_payload(decode=True) if export and not part.is_multipart() else b""
            msg.attachments.append(Attachment(filename or "", mime, content or b"",
                                              not attached and mime.startswith("image/")))
        elif part.is_multipart():
            for child in part.iter_parts():
                visit(child)
        elif mime == "text/html":
            text, links = html_text(part.get_content())
            html.append(text)
            msg.alternatives.extend(links)
        elif mime == "text/plain":
            plain.append(part.get_content().strip())
        else:
            msg.complete = False
        if part.defects:
            msg.complete = False

    visit(mail)
    msg.has_attachments = bool(msg.attachments)
    plain_body, rich_body = "\n".join(plain), "\n".join(html)
    # Keep detailed text alternatives when HTML would lose structured data.
    tokens = r"(?<![\w.+-])[\w.+-]+@[\w.-]+|\d+"
    if rich_body and set(re.findall(tokens, plain_body)) <= set(re.findall(tokens, rich_body)):
        msg.text = rich_body
        msg.alternatives.append(plain_body)
    else:
        msg.text = plain_body
        msg.alternatives.append(rich_body)
    return msg


def _layout(meta, uid):
    # Only the single-line, literal-free subset. Quoted parameters, including
    # filenames, cannot change the number or position of body parts.
    if not isinstance(meta, bytes) or len(meta) > 65536:
        return None
    stack = [[]]
    for match in re.finditer(rb'"(?:[^"\\]|\\.)*"|[()]|[^()"\s{}]+|\S', meta):
        token = match[0]
        if token == b"(":
            if len(stack) > 12:
                return None
            stack.append([])
            continue
        elif token == b")":
            if len(stack) == 1:
                return None
            token = stack.pop()
        elif token in (b'{', b'}', b'"'):
            return None
        stack[-1].append(token)
    if len(stack) != 1 or len(stack[0]) != 2:
        return None
    fields = stack[0][1]
    if not isinstance(fields, list) or len(fields) != 6 or not all(isinstance(k, bytes) for k in fields[::2]):
        return None
    row = dict(zip(fields[::2], fields[1::2]))
    identity, tree = row.get(b"EMAILID"), row.get(b"BODYSTRUCTURE")
    if (row.get(b"UID") != str(uid).encode() or not isinstance(identity, list) or len(identity) != 1
            or not isinstance(identity[0], bytes) or not re.fullmatch(rb"[a-zA-Z0-9_-]{1,255}", identity[0])
            or not isinstance(tree, list)):
        return None
    sizes = []
    for index, part in enumerate(tree, 1):
        if not isinstance(part, list):
            if sizes and part.upper() == b'"MIXED"':
                return identity[0].decode("ascii"), sizes
            return None
        if index == 1:
            continue  # This part, including all alternatives, is always read in full.
        if (index not in SECTIONS or len(part) < 7 or part[5] not in (b'"BASE64"', b'"base64"')
                or not isinstance(part[6], bytes) or not re.fullmatch(rb"[0-9]{1,8}", part[6])):
            return None
        sizes.append(int(part[6]))
    return None


def _section(client, uid, identity, command, section):
    record = next((r for r in _fetch(client, [uid], command) if r[2] is not None), None)
    if (not record or not isinstance(record[2], bytes) or b"BODY[" + section + b"]" not in record[1]
            or b"EMAILID (" + identity.encode() + b")" not in record[1]):
        raise RuntimeError("Missing IMAP section")
    return record[1], record[2]


def _payload(client, uid, identity, index, octets, size):
    _, raw = _section(client, uid, identity, SECTIONS[index], str(index).encode())
    if len(raw) != octets:
        raise RuntimeError("Incomplete IMAP section")
    data = base64.b64decode(raw.replace(b"\r\n", b""), validate=True)
    if len(data) != size:
        raise RuntimeError("IMAP size mismatch")
    return data


def _partial(client, msg, uid, size, export):
    if not {"OBJECTID", "BINARY"}.issubset(getattr(client, "capabilities", ())):
        return None
    response = _ok(client.uid("FETCH", str(uid), STRUCTURE))
    layout = _layout(response[0], uid) if len(response) == 1 else None
    if layout is None:
        return None
    identity, sizes = layout
    _, header = _section(client, uid, identity, HEADER, b"HEADER")
    parser = BytesHeaderParser(policy=policy.default)
    root = parser.parsebytes(header)
    boundary = root.get_boundary()
    if (root.get_content_type() != "multipart/mixed" or root.get_filename() or root.defects
            or root.get_content_disposition() == "attachment" or not boundary
            or not re.fullmatch(r"[A-Za-z0-9'()+_,./:=?-]{1,70}", boundary)):
        return None
    delimiter = b"--" + boundary.encode("ascii")
    _, first = _section(client, uid, identity, MIME[1], b"1.MIME")
    body = parser.parsebytes(first)
    if (body.get_content_type() not in ("text/plain", "text/html", "multipart/alternative")
            or body.get_filename() or body.get_content_disposition() == "attachment" or body.defects):
        return None
    _, text = _section(client, uid, identity, SECTIONS[1], b"1")
    frames = [header, delimiter, b"\r\n", first, text, b"\r\n"]
    parts = []
    for index, octets in enumerate(sizes, 2):
        section = str(index).encode()
        meta, mime = _section(client, uid, identity, MIME[index], section + b".MIME")
        length = re.search(rb"\bBINARY\.SIZE\[" + section + rb"\] ([0-9]{1,8})\b", meta)
        part = parser.parsebytes(mime)
        if (not length or int(length[1]) > octets or part.defects or part.get_content_disposition() != "attachment"
                or part.get("Content-Transfer-Encoding", "").lower() != "base64"
                or part.get_content_maintype() in ("message", "multipart")):
            return None
        decoded = int(length[1])
        parts.append(DeferredPart(identity, decoded, partial(_payload, client, uid, identity, index, octets, decoded)))
        frames.extend((delimiter, b"\r\n", mime, b"\r\n"))
    frames.extend((delimiter, b"--\r\n"))
    # Require canonical framing. Never release an incomplete reconstruction.
    if sum(map(len, frames)) + sum(sizes) != size:
        return None
    result = _parse(replace(msg, attachments=[], alternatives=[]), b"".join(frames), False)
    if not result.complete or len(result.attachments) != len(parts):
        return None
    if export:
        for attachment, part in zip(result.attachments, parts):
            attachment.part = part
    return result


def _load(client, folder, generation, info, export=False, *, selective=False):
    stamp, uid, size, unread = info
    msg = Message(_encode_id(folder, generation, uid), date=stamp.isoformat(), unread=unread, labels=[_label(folder)])
    if size > MAX_BYTES:
        msg.complete = False
        return msg
    if selective or not export:
        result = _partial(client, msg, uid, size, export)
        if result is not None:
            return result
    record = next(_fetch(client, [uid], BODY), None)
    if not record:
        raise NotFound()
    raw = record[2]
    if not raw or len(raw) != size:
        msg.complete = False
        return msg
    return _parse(msg, raw, export)


def _matches_files(msg: Message, terms: Query) -> bool:
    if terms.has_attachment and not msg.has_attachments:
        return False
    if not terms.filenames:
        return True
    names = [fold(a.name) for a in msg.attachments if a.name]
    for negated, values in terms.filenames:
        hit = any(fold(value) in name for value in values for name in names)
        if negated == hit:
            return False
    return True


def _imap_date(day) -> str:
    return f"{day.day:02d}-{MONTHS[day.month - 1]}-{day.year:04d}"


def _imap_secret(key: str) -> str:
    if key in os.environ:
        return os.environ[key]
    if key + "_FILE" in os.environ:
        from pathlib import Path
        return Path(os.environ[key + "_FILE"]).read_text(encoding="utf-8").rstrip("\r\n")
    raise KeyError(key)


class ImapBackend:
    @contextmanager
    def _connect(self):
        vault_url = os.getenv("IMAP_VAULT_URL", "").strip()
        legacy_vault = os.getenv("KEY_VAULT_URI", "").strip()
        if vault_url and legacy_vault and vault_url.rstrip("/") != legacy_vault.rstrip("/"):
            raise ValueError("Conflicting IMAP vault configuration")
        vault = vault_url or legacy_vault
        if vault:
            user_secret = os.getenv("IMAP_USER_SECRET_NAME") or os.getenv("IMAP_USER_SECRET") or "imap-user"
            password_secret = os.getenv("IMAP_PASSWORD_SECRET_NAME") or os.getenv("IMAP_PASSWORD_SECRET") or "imap-password"
            user = key_vault_secret(vault, user_secret)
            password = key_vault_secret(vault, password_secret)
        else:
            user, password = _imap_secret("IMAP_USER"), _imap_secret("IMAP_PASSWORD")
        if not user or not password:
            raise ValueError("Missing IMAP credentials")
        with ReadOnlyIMAP(os.environ["IMAP_HOST"], int(os.getenv("IMAP_PORT", "993")),
                          ssl_context=ssl.create_default_context(), timeout=60) as client:
            client.login(quote(user), password)
            # imaplib caches the greeting's capabilities, not the authenticated set.
            advertised = _ok(client.capability())[-1]
            client.capabilities = tuple(advertised.decode("ascii").upper().split())
            yield client

    @contextmanager
    def _open(self, message_id):
        folder, generation, uid = _decode_id(message_id)
        with self._connect() as client:
            if _examine(client, folder) != generation:
                raise NotFound()
            info = next(_info(client, [uid]), None)
            if not info:
                raise NotFound()
            yield client, folder, generation, info

    def get(self, message_id: str, *, with_attachments: bool = False) -> Message:
        with self._open(message_id) as args:
            return _load(*args, export=with_attachments)

    @contextmanager
    def preview_message(self, message_id: str):
        with self._open(message_id) as args:
            yield _load(*args, export=True, selective=True)

    def sync(self, state: dict | None, wanted: int) -> SyncPage:
        positions, pending = {}, False
        if state is not None:
            positions, pending = state.get("positions"), state.get("pending")
            if state.get("provider") != "imap" or not isinstance(positions, dict) or type(pending) is not bool:
                raise UserError()
            for entry in positions.values():
                if (not isinstance(entry, list) or len(entry) != 3
                        or not all(type(v) is int and 0 <= v < 2**32 for v in entry)
                        or entry[1] > entry[2] or not entry[0]):
                    raise UserError()
        with self._connect() as client:
            folders = {hashlib.sha256(raw.encode()).hexdigest()[:32]: raw for raw in _folders(client, Query())}
            if positions.keys() - folders.keys():
                raise StaleCursor()
            if not pending:
                # Pin every folder before releasing the first page. Later arrivals
                # must not shift, starve or extend a window already in progress.
                for key, folder in folders.items():
                    generation = _examine(client, folder)
                    previous, last, _ = positions.get(key, [generation, 0, 0])
                    if generation != previous:
                        raise StaleCursor()
                    next_uid = client.response("UIDNEXT")[1][0]
                    if not next_uid or not last < int(next_uid) <= 2**32:
                        raise SyncUnavailable()
                    positions[key] = [generation, last, int(next_uid) - 1]
            messages = []
            used = 0
            for key in sorted(positions):
                generation, last, upper = positions[key]
                if last == upper:
                    continue
                if len(messages) == wanted:
                    break
                folder = folders[key]
                if _examine(client, folder) != generation:
                    raise StaleCursor()
                hits = sorted(_search(client, f"UID {last + 1}:{upper}"))
                if any(not last < uid <= upper for uid in hits):
                    raise SyncUnavailable()
                batch = hits[:wanted - len(messages)]
                info = {entry[1]: entry for entry in _info(client, batch)}
                if info.keys() != set(batch):
                    raise SyncUnavailable()
                for uid in batch:
                    item = info[uid]
                    cost = item[2] if item[2] <= MAX_BYTES else 0
                    if used + cost > 64 * 1024 * 1024:
                        return SyncPage(messages, dict(provider="imap", positions=positions, pending=True), True)
                    messages.append(_load(client, folder, generation, item))
                    used += cost
                    positions[key][1] = uid
                if len(batch) == len(hits):
                    positions[key][1] = upper
            more = any(last < upper for _, last, upper in positions.values())
            return SyncPage(messages, dict(provider="imap", positions=positions, pending=more), more)

    def search(self, query: str, wanted: int, page_token: str, *,
               utc_window: tuple[datetime, datetime] | None = None) -> SearchPage:
        terms = parse_query(query)
        if utc_window is not None:
            # IMAP SINCE/BEFORE ignore offsets. Pad by a day and enforce exact UTC below.
            # Prepending after parse_query ensures top-level OR in the query cannot escape the window.
            lo = (utc_window[0] - timedelta(days=1)).date()
            hi = (utc_window[1] + timedelta(days=1)).date()
            terms.keys = [f"SINCE {_imap_date(lo)}", f"BEFORE {_imap_date(hi)}", *terms.keys]
        if page_token and not re.fullmatch(r"\d{1,7}", page_token):
            raise UserError()
        offset = int(page_token or 0)
        candidates, messages = [], []
        total = 0
        with self._connect() as client:
            for folder in _folders(client, terms):
                generation = _examine(client, folder)
                uids = sorted(_matches(client, terms), reverse=True)
                if utc_window is None:
                    total += len(uids)
                    for info in _info(client, uids[:offset + wanted]):
                        candidates.append((info, folder, generation))
                else:
                    matched = 0
                    for i in range(0, len(uids), 300):
                        for info in _info(client, uids[i:i + 300]):
                            if utc_window[0] <= info[0] < utc_window[1]:
                                candidates.append((info, folder, generation))
                                matched += 1
                                total += 1
                        if matched >= offset + wanted:
                            total += len(uids) - min(len(uids), i + 300)
                            break
            candidates.sort(reverse=True)
            current, used = None, 0
            for info, folder, generation in candidates[offset:offset + wanted]:
                cost = info[2] if info[2] <= MAX_BYTES else 0
                if used + cost > 64 * 1024 * 1024:
                    break
                if current != folder:
                    if _examine(client, folder) != generation:
                        raise NotFound()
                    current = folder
                msg = _load(client, folder, generation, info)
                if _matches_files(msg, terms):
                    messages.append(msg)
                used += cost
                offset += 1
        return SearchPage(messages, str(offset) if offset < total and offset > int(page_token or 0) else None)
