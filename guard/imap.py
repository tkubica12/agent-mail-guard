"""TLS IMAP, EXAMINE only, never mark messages seen."""

import base64
import hashlib
import imaplib
import os
import re
import ssl
from contextlib import contextmanager
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.utils import parseaddr

from .azure import key_vault_secret
from .model import Attachment, Message, NotFound, SearchPage, StaleCursor, SyncPage, SyncUnavailable, UserError
from .query import HEADERS, Query, parse_query, quote, render
from .sanitizer import fold
from .text import html_text

MAX_BYTES = 40 * 1024 * 1024
SKIP = {"spam", "junk", "trash", "kos", "bin", "deleted", "deleted items", "deleted messages",
        "odstranene", "smazane", "nevyzadana posta"}
INFO = "(UID INTERNALDATE RFC822.SIZE FLAGS)"
BODY = "(UID BODY.PEEK[])"
ALLOWED_FETCH = {INFO, BODY} | {f"(UID BODY.PEEK[HEADER.FIELDS ({field})])" for field in HEADERS}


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


def _load(client, folder, generation, info, export=False):
    stamp, uid, size, unread = info
    msg = Message(_encode_id(folder, generation, uid), date=stamp.isoformat(), unread=unread, labels=[_label(folder)])
    if size > MAX_BYTES:
        msg.complete = False
        return msg
    record = next(_fetch(client, [uid], BODY), None)
    if not record:
        raise NotFound()
    raw = record[2]
    if not raw or len(raw) != size:
        msg.complete = False
        return msg
    return _parse(msg, raw, export)


class ImapBackend:
    @contextmanager
    def _connect(self):
        vault = os.getenv("KEY_VAULT_URI")
        if vault:
            user = key_vault_secret(vault, os.getenv("IMAP_USER_SECRET", "imap-user"))
            password = key_vault_secret(vault, os.getenv("IMAP_PASSWORD_SECRET", "imap-password"))
        else:
            user, password = os.environ["IMAP_USER"], os.environ["IMAP_PASSWORD"]
        if not user or not password:
            raise ValueError("Missing IMAP credentials")
        with ReadOnlyIMAP(os.environ["IMAP_HOST"], int(os.getenv("IMAP_PORT", "993")),
                          ssl_context=ssl.create_default_context(), timeout=60) as client:
            client.login(quote(user), password)
            yield client

    def get(self, message_id: str, *, with_attachments: bool = False) -> Message:
        folder, generation, uid = _decode_id(message_id)
        with self._connect() as client:
            if _examine(client, folder) != generation:
                raise NotFound()
            info = next(_info(client, [uid]), None)
            if not info:
                raise NotFound()
            return _load(client, folder, generation, info, with_attachments)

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
        if page_token and not re.fullmatch(r"\d{1,7}", page_token):
            raise UserError()
        offset = int(page_token or 0)
        candidates, messages = [], []
        total = 0
        with self._connect() as client:
            for folder in _folders(client, terms):
                generation = _examine(client, folder)
                uids = sorted(_matches(client, terms), reverse=True)
                total += len(uids)
                for info in _info(client, uids[:offset + wanted]):
                    if utc_window and not utc_window[0] <= info[0] < utc_window[1]:
                        continue
                    candidates.append((info, folder, generation))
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
                if not terms.has_attachment or msg.has_attachments:
                    messages.append(msg)
                used += cost
                offset += 1
        return SearchPage(messages, str(offset) if offset < total and offset > int(page_token or 0) else None)
