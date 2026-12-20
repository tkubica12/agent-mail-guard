"""The only path from provider objects to agent-visible JSON."""

import base64
import os
import re
from dataclasses import dataclass

from .model import Message, Provider, UserError
from .sanitizer import REDACTED, WITHHELD_NOTE, assess, fold, normalize, redact


@dataclass(frozen=True)
class Policy:
    attachments: bool = False
    max_results: int = 100
    max_chars: int = 200_000
    max_mb: int = 25
    deny: tuple[str, ...] = ()

    def __post_init__(self):
        if type(self.attachments) is not bool:
            raise ValueError("Invalid attachment policy")
        for limit, maximum in ((self.max_results, 100), (self.max_chars, 200_000), (self.max_mb, 25)):
            if type(limit) is not int or not 1 <= limit <= maximum:
                raise ValueError("Invalid policy limit")
        object.__setattr__(self, "deny", tuple(fold(normalize(word.strip())) for word in self.deny))

    @classmethod
    def from_env(cls):
        return cls(
            attachments=os.getenv("MAIL_ALLOW_ATTACHMENTS") == "true",
            max_results=int(os.getenv("MAIL_MAX_RESULTS", "100")),
            max_chars=int(os.getenv("MAIL_MAX_CHARS", "200000")),
            max_mb=int(os.getenv("MAIL_MAX_MB", "25")),
            deny=tuple(w for w in os.getenv("MAIL_WITHHOLD", "").split(";") if w.strip()),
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


def _name(name: str, index: int) -> str:
    # Sanitize before splitting paths: a slash can be part of an identifier.
    clean = redact(name)[0].replace("\\", "/").split("/")[-1]
    clean = re.sub(r'[:*?"<>|\x00-\x1f\x7f]', "_", clean).strip(" .")
    if not clean or len(clean) > 180 or re.match(r"(?i)^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)", clean):
        return f"attachment-{index}"
    return clean


class Guard:
    def __init__(self, provider: Provider, policy: Policy = Policy()):
        self.provider = provider
        self.policy = policy

    def _release(self, msg: Message) -> tuple[dict, str | None, int]:
        fields = [msg.text, msg.snippet, *msg.alternatives, msg.sender, msg.sender_name, msg.to, msg.cc,
                  msg.date, msg.thread_id, *msg.labels, *(a.name for a in msg.attachments)]
        complete = msg.complete and len(msg.subject) + sum(len(v) for v in fields if v) <= 2_000_000
        verdict = None
        if complete:
            verdict = assess(sender=msg.sender, subject=msg.subject,
                             text="\n".join(v for v in fields if v is not None), deny=self.policy.deny)
        summary = dict(id=_id(msg.id), unread=bool(msg.unread), has_attachments=bool(msg.has_attachments))
        if not verdict or verdict.withheld:
            summary.update(subject=REDACTED, snippet=None, security_withheld=True,
                           security_category=verdict.category if verdict else "incomplete",
                           thread_id=None, date=None, sender_name=None, to=None, labels=[])
            summary["from"] = None
            return summary, None, 0

        def clean(value: str | None) -> str | None:
            return redact(value)[0] if value is not None else None

        body, count = redact(msg.text)
        # Provider snippets can start or end inside a secret. Never echo them.
        summary.update(subject=clean(msg.subject), thread_id=clean(msg.thread_id), date=clean(msg.date),
                       sender_name=clean(msg.sender_name), to=clean(msg.to), labels=[clean(s) for s in msg.labels],
                       snippet=" ".join(body.split())[:min(self.policy.max_chars, 200)])
        summary["from"] = clean(msg.sender)
        return summary, body, count

    def search(self, query: str = "", max_results: int = 20, page_token: str = "") -> dict:
        wanted = _limit(max_results, 1, self.policy.max_results)
        page = self.provider.search(_string(query, 2048), wanted, _string(page_token, 4096))
        emails = [self._release(m)[0] for m in page.messages[:wanted]]
        return dict(count=len(emails), withheld=sum(bool(e.get("security_withheld")) for e in emails),
                    emails=emails, next_page_token=page.next_page_token)

    def read(self, message_id: str, max_chars: int = 20_000) -> dict:
        limit = _limit(max_chars, 500, self.policy.max_chars)
        msg = self.provider.get(_id(message_id))
        summary, body, count = self._release(msg)
        if body is None:
            return dict(summary, body=None, note=WITHHELD_NOTE)
        return dict(summary, cc=redact(msg.cc)[0] if msg.cc is not None else None, body=body[:limit],
                    body_chars=len(body), body_truncated=len(body) > limit, redactions=count)

    def attachments(self, message_id: str, include_inline_images: bool = False, max_mb: int = 25) -> dict:
        key = _id(message_id)
        budget = _limit(max_mb, 1, self.policy.max_mb) * 1024 * 1024
        if type(include_inline_images) is not bool:
            raise UserError()
        if not self.policy.attachments:
            return dict(subject=None, attachments=[], skipped=[], note="Attachment export disabled by policy.")
        msg = self.provider.get(key, with_attachments=True)
        summary, body, _ = self._release(msg)
        if body is None:
            return dict(subject=REDACTED, security_withheld=True, attachments=[], skipped=[], note=WITHHELD_NOTE)
        saved, skipped = [], []
        for index, item in enumerate(msg.attachments, 1):
            name = _name(item.name, index)
            mime = item.content_type.partition(";")[0].lower().strip()
            reason = None
            if mime.startswith("message/") or normalize(item.name).rstrip(" .").lower().endswith((".eml", ".msg")):
                reason = "embedded email"
            elif item.inline and not include_inline_images:
                reason = "inline image"
            elif len(item.content) > budget:
                reason = "size limit"
            if reason:
                skipped.append(dict(name=name, reason=reason))
                continue
            budget -= len(item.content)
            if not re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", mime):
                mime = "application/octet-stream"
            saved.append(dict(name=name, content_type=redact(mime)[0], size=len(item.content),
                              content_base64=base64.b64encode(item.content).decode("ascii")))
        return dict(subject=summary["subject"], attachments=saved, skipped=skipped)


def configured() -> Guard:
    kind = os.environ["MAIL_BACKEND"]
    if kind == "imap":
        from .imap import ImapBackend
        return Guard(ImapBackend(), Policy.from_env())
    if kind == "gmail":
        from .gmail import GmailBackend
        return Guard(GmailBackend(), Policy.from_env())
    raise ValueError("Unknown provider")
