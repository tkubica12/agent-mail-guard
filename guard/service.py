"""The only path from provider objects to agent-visible JSON."""

import base64
import json
import logging
import os
import re
from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from email.utils import getaddresses, parsedate_to_datetime

from . import documents
from .detector import Detector, chunks, configured_detector
from .model import Message, NotFound, Provider, SyncUnavailable, UserError
from .pickup import NOTE, Pickup
from .sanitizer import REDACTED, WITHHELD_NOTE, Verdict, assess, fold, normalize, redact
from .text import neutralize_markup, trim_thread


def received(msg: Message) -> datetime | None:
    if not msg.date:
        return None
    try:
        try:
            stamp = datetime.fromisoformat(msg.date)
        except ValueError:
            stamp = parsedate_to_datetime(msg.date)
        return stamp.astimezone(timezone.utc) if stamp.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


@dataclass(frozen=True)
class Policy:
    attachments: bool = False
    originals: bool = False
    max_results: int = 100
    max_chars: int = 200_000
    max_mb: int = 25
    deny: tuple[str, ...] = ()
    strip_quotes: bool = False
    strip_signature: bool = False
    access: str = "read"
    labels: tuple[str, ...] = ()
    senders: tuple[str, ...] = ()
    max_age_days: int = 0
    original_links: bool = False

    def __post_init__(self):
        if self.access not in ("metadata", "preview", "read") or not 0 <= self.max_age_days <= 36500:
            raise ValueError("Invalid mail restriction")
        if type(self.attachments) is not bool or type(self.originals) is not bool:
            raise ValueError("Invalid attachment policy")
        for limit, maximum in ((self.max_results, 100), (self.max_chars, 200_000), (self.max_mb, 25)):
            if type(limit) is not int or not 1 <= limit <= maximum:
                raise ValueError("Invalid policy limit")
        object.__setattr__(self, "deny", tuple(fold(normalize(word.strip())) for word in self.deny))

    def allows(self, msg: Message) -> bool:
        if self.labels and not set(self.labels).intersection(msg.labels):
            return False
        if self.senders:
            addresses = getaddresses([msg.sender])
            if len(addresses) != 1 or addresses[0][1].casefold() not in {s.casefold() for s in self.senders}:
                return False
        if self.max_age_days:
            stamp = received(msg)
            if not stamp:
                return False
            age = datetime.now(timezone.utc) - stamp
            if not timedelta() <= age <= timedelta(days=self.max_age_days):
                return False
        return True

    @classmethod
    def from_env(cls):
        if os.getenv("MAIL_ATTACHMENT_PREVIEWS") == "true" or os.getenv("MAIL_ATTACHMENT_ORIGINALS") == "true":
            documents.native_version()
            documents.converter_mode()

        def allowed(key):
            if key not in os.environ:
                return ()
            values = tuple(s.strip() for s in os.environ[key].split(";"))
            if not all(values):
                raise ValueError("Empty allowlist entry")
            return values

        return cls(
            attachments=os.getenv("MAIL_ATTACHMENT_PREVIEWS") == "true",
            originals=os.getenv("MAIL_ATTACHMENT_ORIGINALS") == "true",
            max_results=int(os.getenv("MAIL_MAX_RESULTS", "100")),
            max_chars=int(os.getenv("MAIL_MAX_CHARS", "200000")),
            max_mb=int(os.getenv("MAIL_MAX_MB", "25")),
            deny=tuple(w for w in os.getenv("MAIL_WITHHOLD", "").split(";") if w.strip()),
            strip_quotes=os.getenv("MAIL_STRIP_QUOTES") == "true",
            strip_signature=os.getenv("MAIL_STRIP_SIGNATURE") == "true",
            access=os.getenv("MAIL_ACCESS", "read"),
            labels=allowed("MAIL_ALLOWED_LABELS"),
            senders=allowed("MAIL_ALLOWED_SENDERS"),
            max_age_days=int(os.getenv("MAIL_MAX_AGE_DAYS", "0")),
            original_links=os.getenv("MAIL_ORIGINAL_LINKS") == "true",
        )


def _limit(value: int, low: int, high: int) -> int:
    if type(value) is not int:
        raise UserError()
    return min(high, max(low, value))


def _string(value: str, length: int) -> str:
    if not isinstance(value, str) or len(value) > length or re.search(r"[\x00-\x1f\x7f]", value):
        raise UserError()
    return value.strip()


def _id(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[0-9]+\.[0-9]+)?", _string(value, 1024)):
        raise UserError()
    return value.strip()


class Guard:
    def __init__(self, provider: Provider, policy: Policy = Policy(), detector: Detector | None = None):
        self.provider = provider
        self.policy = policy
        self.detector = detector

    def _inspect(self, fields: list[str]) -> Verdict:
        if self.detector is None:
            return Verdict(False)
        try:
            for chunk in chunks("\n".join(fields)):
                result = self.detector.attack(chunk)
                if type(result) is not bool:
                    raise ValueError("Invalid assessment")
                if result:
                    return Verdict(True, "document_attack")
        except Exception:
            logging.error("Document assessment unavailable")
            return Verdict(True, "detector_unavailable")
        return Verdict(False)

    @property
    def files_enabled(self):
        return self.policy.access == "read" and (self.policy.attachments or self.policy.originals)

    def _release(self, msg: Message, *, reading=False) -> tuple[dict, str | None, int]:
        fields = [msg.text, msg.snippet, *msg.alternatives, msg.sender, msg.sender_name, msg.to, msg.cc,
                  msg.date, msg.thread_id, *msg.labels, *(a.name for a in msg.attachments)]
        complete = msg.complete and len(msg.subject) + sum(len(v) for v in fields if v) <= 2_000_000
        if not self.policy.allows(msg):
            verdict = Verdict(True, "restricted")
        elif not complete:
            verdict = Verdict(True, "incomplete")
        else:
            pickup = Pickup([msg.subject, *fields])
            verdict = assess(sender=msg.sender, subject=msg.subject,
                             text="\n".join(v for v in fields if v is not None), deny=self.policy.deny, pickup=pickup)
        summary = dict(id=_id(msg.id), unread=bool(msg.unread), has_attachments=bool(msg.has_attachments))
        if verdict.category == "restricted":
            summary.update(unread=False, has_attachments=False)

        def withheld(category):
            return {**summary, "subject": REDACTED, "snippet": None, "security_withheld": True,
                    "security_category": category, "thread_id": None, "date": None, "sender_name": None,
                    "to": None, "from": None, "labels": []}, None, 0

        if verdict.withheld:
            if verdict.category == "pickup_credential":
                summary["pickup_note"] = NOTE
            return withheld(verdict.category)

        def clean(value: str | None) -> str | None:
            return redact(pickup.mask(value), pickup=pickup)[0] if value is not None else None

        plain = neutralize_markup(msg.text)
        masked = pickup.mask(plain)
        full, count = redact(masked, pickup=pickup)
        count += max(0, masked.count(REDACTED) - plain.count(REDACTED))
        if pickup.active:
            summary["pickup_note"] = pickup.note
        body = trim_thread(full, self.policy.strip_quotes, self.policy.strip_signature)
        if body != full:
            body, additional = redact(body, pickup=pickup)
            count += additional
        # Provider snippets can start or end inside a secret. Never echo them.
        snippet = " ".join(body.split())[:min(self.policy.max_chars, 200)]
        labels = [clean(s) for s in msg.labels if not self.policy.labels or s in self.policy.labels]
        headers = {k: clean(v) for k, v in {"from": msg.sender, "subject": msg.subject, "thread_id": msg.thread_id,
                                          "date": msg.date, "sender_name": msg.sender_name, "to": msg.to}.items()}
        if not pickup.active and self.policy.original_links and hasattr(self.provider, "original_url"):
            headers["original_url"] = self.provider.original_url(msg)
        if self.detector is not None:
            document = [v for v in headers.values() if v] + labels + [clean(msg.cc) or "", snippet, body]
            if body != full:
                document.append(full)
            for index, item in enumerate(msg.attachments, 1):
                document.extend((documents.filename(pickup.mask(item.name), index),
                                 documents.TYPES.get(documents.kind_of(item), "application/octet-stream")))
            check = self._inspect(document)
            if check.withheld:
                return withheld(check.category)
        summary.update(headers, labels=labels, snippet=None if self.policy.access == "metadata" else snippet)
        if self.policy.access != "read":
            return summary, None, 0
        if reading:
            summary["cc"] = clean(msg.cc)
            if self.files_enabled:
                summary["attachments"] = documents.inventory(msg, self.policy, pickup)
        return summary, body, count

    def search(self, query: str = "", max_results: int = 20, page_token: str = "") -> dict:
        wanted = _limit(max_results, 1, self.policy.max_results)
        page = self.provider.search(_string(query, 2048), wanted, _string(page_token, 4096))
        emails = [self._release(m)[0] for m in page.messages[:wanted] if self.policy.allows(m)]
        return dict(count=len(emails), withheld=sum(bool(e.get("security_withheld")) for e in emails),
                    emails=emails, next_page_token=page.next_page_token)

    def sync(self, cursor: str = "", max_results: int = 20) -> dict:
        wanted = _limit(max_results, 1, self.policy.max_results)
        cursor = _string(cursor, 12000)
        state = None
        if cursor:
            try:
                state = json.loads(base64.b64decode(cursor, altchars=b"-_", validate=True))
            except (ValueError, RecursionError):
                raise UserError() from None
            if not isinstance(state, dict) or state.get("version") != 1:
                raise UserError()
        page = self.provider.sync(state, wanted)
        if len(page.messages) > wanted:
            raise SyncUnavailable()
        emails = [self._release(msg)[0] for msg in page.messages if self.policy.allows(msg)]
        if any(item.get("security_category") == "detector_unavailable" for item in emails):
            raise SyncUnavailable()
        raw = json.dumps({"version": 1, **page.state}, separators=(",", ":")).encode()
        checkpoint = base64.urlsafe_b64encode(raw).decode()
        if len(checkpoint) > 12000 or (page.has_more and checkpoint == cursor):
            raise SyncUnavailable()
        return dict(emails=emails, count=len(emails), withheld=sum(bool(e.get("security_withheld")) for e in emails),
                    next_cursor=checkpoint, has_more=page.has_more)

    def _message(self, key):
        # Original-file workflows always retain byte-bound inventory IDs.
        if self.files_enabled and not self.policy.originals and hasattr(self.provider, "preview_message"):
            return self.provider.preview_message(key)
        return nullcontext(self.provider.get(key, with_attachments=self.files_enabled))

    def read(self, message_id: str, max_chars: int = 20_000) -> dict:
        limit = _limit(max_chars, 500, self.policy.max_chars)
        with self._message(_id(message_id)) as msg:
            return self.read_result(msg, limit)

    def read_result(self, msg: Message, limit: int) -> dict:
        summary, body, count = self._release(msg, reading=True)
        if body is None:
            return dict(summary, body=None, note=WITHHELD_NOTE)
        return dict(summary, body=body[:limit],
                    body_chars=len(body), body_truncated=len(body) > limit, redactions=count)

    def attachments(self, message_id: str, include_inline_images: bool = False, max_mb: int = 25) -> dict:
        key = _id(message_id)
        _limit(max_mb, 1, self.policy.max_mb)
        if type(include_inline_images) is not bool:
            raise UserError()
        if not self.files_enabled:
            return dict(subject=None, attachments=[], skipped=[], note="Attachment export disabled by policy.")
        with self._message(key) as msg:
            summary, body, _ = self._release(msg, reading=True)
        if body is None:
            return dict(subject=REDACTED, security_withheld=True, attachments=[], skipped=[], note=WITHHELD_NOTE)
        return dict(subject=summary["subject"], attachments=summary["attachments"], skipped=[],
                    note="Inventory only. No attachment bytes.")

    def _select(self, message_id, ids, *, original=False, fetch=True, allow=None):
        with self._message(_id(message_id)) as msg:
            if allow is not None:
                allow(msg)
            summary, body, _ = self._release(msg, reading=True)
            selected = {}
            if body is None:
                return msg, summary, selected
            for index, (info, item) in enumerate(zip(summary["attachments"], msg.attachments), 1):
                if info["attachment_id"] not in ids:
                    continue
                if original and (item.part or info["format"] == "zip" or "pickup_note" in summary):
                    raise NotFound()
                if fetch and item.part and info["status"] == "available":
                    data = item.part.fetch()
                    if not isinstance(data, bytes) or len(data) != info["size"]:
                        raise ValueError("Invalid deferred part")
                    item = replace(item, content=data, part=None)
                selected[info["attachment_id"]] = index, info, item
        return msg, summary, selected

    def _document(self, message_id, attachment_id, member_id, limit, *, original=False, allow=None):
        if not self.files_enabled or not (self.policy.originals if original else self.policy.attachments):
            raise NotFound()
        if not documents.valid_id(attachment_id) or (member_id is not None and not documents.valid_id(member_id)):
            raise UserError()
        if original and member_id is not None:
            raise NotFound()
        msg, summary, selected = self._select(message_id, [attachment_id], original=original, allow=allow)
        if summary.get("security_withheld"):
            return dict(status="withheld", security_category=summary["security_category"], security_withheld=True), None
        if attachment_id not in selected:
            raise NotFound()
        index, info, item = selected[attachment_id]
        result = documents.preview(self, msg, info, item, member_id, limit)
        if not original or result["status"] != "ok" or "pickup_note" in result or result["truncated"]:
            return result, None
        return result, (msg, summary, index, info, item)

    def attachment_preview(self, message_id, attachment_id, member_id=None, max_chars=20000):
        limit = _limit(max_chars, 500, self.policy.max_chars)
        return self._document(message_id, attachment_id, member_id, limit)[0]

    def preview_budget(self, message_id, attachment_ids, max_chars=None):
        _id(message_id)
        count = documents.batch_size(attachment_ids)
        limit = min(20000, self.policy.max_chars) if max_chars is None else max_chars
        if type(limit) is not int or not 1 <= limit <= self.policy.max_chars:
            raise UserError()
        if self.policy.access != "read" or not self.policy.attachments:
            raise NotFound()
        return count, limit

    def attachment_previews(self, message_id: str, attachment_ids: list[str], max_chars: int | None = None) -> dict:
        count, limit = self.preview_budget(message_id, attachment_ids, max_chars)
        msg, summary, selected = self._select(message_id, attachment_ids, fetch=limit >= count)
        if summary.get("security_withheld"):
            return dict(results=[dict(attachment_id=key, status="withheld", security_withheld=True,
                                      security_category=summary["security_category"]) for key in attachment_ids])
        return documents.previews(self, msg, selected, attachment_ids, limit)


def configured(*, allow_retries: bool = True) -> Guard:
    kind = os.environ["MAIL_BACKEND"]
    if kind == "imap":
        from .imap import ImapBackend
        return Guard(ImapBackend(), Policy.from_env(), configured_detector())
    if kind == "gmail":
        from .gmail import GmailBackend
        return Guard(GmailBackend(allow_retries=allow_retries), Policy.from_env(), configured_detector())
    raise ValueError("Unknown provider")
