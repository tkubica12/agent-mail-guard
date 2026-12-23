"""One bounded historical search or one specific original. Never transferable."""

import base64
import hashlib
import os
import re
import time
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone

from .approval import Approvals, Unavailable, digest
from .detector import detector_mode
from .documents import MAX_FILE, native_version
from .enrollment import Trust, settings
from .imap import ImapBackend
from .model import UserError
from .quota import FIELDS
from .service import Guard, received

SUBJECT = r"\w[\w -]{0,78}\w"


class PolicyError(Exception):
    """Only fixed, actionable messages may be returned to a caller."""


def enabled():
    return os.getenv("MAIL_EXCEPTIONS") == "true"


def describe(policy):
    active = enabled() and policy.max_age_days > 0 and policy.access == "read"
    days = int(os.getenv("MAIL_EXCEPTION_MAX_DAYS", "31")) if active else 31
    messages = int(os.getenv("MAIL_EXCEPTION_MAX_RESULTS", "10")) if active else 10
    if not 1 <= days <= 366 or not 1 <= messages <= 100:
        raise ValueError("Invalid exception limits")
    originals = policy.originals and policy.access == "read"
    if active or originals:
        settings(guard=True)  # Fail closed without the owner allowlist and the guard's own trust store.
    return dict(access=policy.access, max_age_days=policy.max_age_days, max_results=policy.max_results,
                max_chars=policy.max_chars, max_mb=policy.max_mb,
                attachments=False,  # inventory only; never file bytes
                attachment_previews=policy.attachments and policy.access == "read",
                attachment_originals=originals,
                attachment_max_bytes=min(MAX_FILE, policy.max_mb * 1024 * 1024),
                daily={k: int(os.environ["MAIL_DAILY_" + k.upper()]) for k in FIELDS
                       if "MAIL_DAILY_" + k.upper() in os.environ},
                exceptions=dict(enabled=active, max_days=days, max_results=min(messages, policy.max_results),
                                subject_filter="Literal case-insensitive subject substring, not a query or body search.",
                                max_chars=min(20000, policy.max_chars)))


def check_limits(policy, operation, args):
    for name in ("max_results", "max_chars", "max_mb"):
        low = min(500, policy.max_chars) if name == "max_chars" and operation != "attachment_previews" else 1
        if name in args and type(args[name]) is int and not low <= args[name] <= getattr(policy, name):
            raise PolicyError("Outside policy limits. Check policy and reduce the requested size.")
    if operation == "attachments" and (policy.access != "read" or not (policy.attachments or policy.originals)):
        raise PolicyError("Attachments are disabled. Use search or read within policy.")
    if operation == "read" and policy.access != "read":
        raise PolicyError("Body access is disabled. Use search within policy.")
    if operation != "search" or not policy.max_age_days or not isinstance(args.get("query"), str):
        return
    # A usability hint for explicit date predicates; the actual boundary is
    # still enforced on every provider result, regardless of search syntax.
    cutoff = datetime.now(timezone.utc) - timedelta(days=policy.max_age_days)
    for op, value in re.findall(r'\b(before|after|older_than|newer_than|older|newer):\s*"?([0-9./dmy-]+)',
                                args["query"].lower()):
        if op.endswith("_than"):
            match = re.fullmatch(r"([0-9]{1,8})([dmy])", value)
            if not match:
                continue
            days = int(match[1]) * {"d": 1, "m": 30, "y": 365}[match[2]]
            outside = days > policy.max_age_days or (days == policy.max_age_days and op == "older_than")
        else:
            try:
                if value.isdecimal():
                    outside = int(value) < cutoff.timestamp()
                else:
                    fmt = "%d.%m.%Y" if "." in value else "%Y-%m-%d"
                    day = datetime.strptime(value.replace("/", "-"), fmt).date()
                    outside = day < cutoff.date() or (day == cutoff.date() and op in ("before", "older"))
            except ValueError:
                continue
        if outside:
            raise PolicyError("Outside the normal age window. Narrow the dates or explicitly prepare a historical request.")


def _day(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise PolicyError("Use UTC dates YYYY-MM-DD, end exclusive.")
    try:
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
    except ValueError:
        raise PolicyError("Use valid UTC dates YYYY-MM-DD, end exclusive.") from None


def scope(policy, start_date=None, end_date=None, subject=None, max_results=1):
    limits = describe(policy)["exceptions"]
    if not limits["enabled"]:
        raise PolicyError("Historical access is not available. Check policy.")
    start, end = _day(start_date), _day(end_date)
    cutoff = datetime.fromtimestamp(time.time(), timezone.utc) - timedelta(days=policy.max_age_days)
    if start.year < 1971 or not start < end <= cutoff or (end - start).days > limits["max_days"]:
        raise PolicyError(f"Use 1-{limits['max_days']} full UTC days since 1971 before the normal age window; end exclusive.")
    if (not isinstance(subject, str) or "_" in subject or "  " in subject or not re.fullmatch(SUBJECT, subject)):
        raise PolicyError("Use a literal subject fragment of 2-80 letters or digits, optionally separated by spaces or hyphens.")
    if type(max_results) is not int or not 1 <= max_results <= limits["max_results"]:
        raise PolicyError("Reduce max_results to the exception limit in policy.")
    backend = os.environ["MAIL_BACKEND"]
    if backend not in ("imap", "gmail"):
        raise ValueError("Invalid backend")
    binding = digest([asdict(policy), limits, backend, detector_mode(), os.environ["MAIL_MAILBOX_ID"]])
    return dict(start_date=start_date, end_date=end_date, subject=subject, max_results=max_results,
                max_chars=limits["max_chars"], binding=binding)


def _execute(service, approved, expires):
    fields = {k: approved[k] for k in ("start_date", "end_date", "subject", "max_results")}
    if approved != scope(service.policy, **fields) or time.time() >= expires:
        raise Unavailable()
    start, end = _day(fields["start_date"]), _day(fields["end_date"])
    if os.environ["MAIL_BACKEND"] == "gmail":
        dates = f"after:{int(start.timestamp()) - 1} before:{int(end.timestamp())}"
    else:
        # IMAP SINCE/BEFORE ignore offsets. Recheck exact UTC below.
        dates = f"after:{(start - timedelta(days=1)).date()} before:{(end + timedelta(days=1)).date()}"
    query = f'{dates} subject:"{fields["subject"]}"'
    if isinstance(service.provider, ImapBackend):
        page = service.provider.search(query, fields["max_results"], "", utc_window=(start, end))
    else:
        page = service.provider.search(query, fields["max_results"], "")
    policy = replace(service.policy, max_age_days=0, attachments=False, originals=False, original_links=False)
    guard = Guard(service.provider, policy, service.detector)
    emails = []
    for msg in page.messages[:fields["max_results"]]:
        stamp = received(msg)
        if (not stamp or not start <= stamp < end or not policy.allows(msg)
                or fields["subject"].casefold() not in msg.subject.casefold()):
            continue
        if time.time() >= expires:
            raise Unavailable()
        result = guard.read_result(msg, approved["max_chars"])
        if result.get("security_category") == "detector_unavailable":
            raise Unavailable()
        for key in ("id", "thread_id", "has_attachments"):
            result.pop(key, None)
        emails.append(result)
    return dict(status="completed", emails=emails, count=len(emails),
                withheld=sum(bool(e.get("security_withheld")) for e in emails))


def _original(service, message_id, attachment_id):
    _, selected = service._document(message_id, attachment_id, None, service.policy.max_chars, original=True)
    if selected is None:
        raise Unavailable()
    msg, summary, index, info, item = selected
    converter = os.getenv("MAIL_CONVERTER_URL")
    if version := native_version():
        converter = ["native", version]
    elif "MAIL_CONVERTER_PACKAGES" in os.environ:
        converter = ["isolated", os.environ["MAIL_CONVERTER_PACKAGES"]]
    binding = digest([asdict(service.policy), describe(service.policy), os.environ["MAIL_BACKEND"],
                      os.environ["MAIL_MAILBOX_ID"], detector_mode(), converter,
                      os.getenv("MAIL_CONVERTER_RESOURCE"), msg.id, msg.subject, msg.sender, msg.date, msg.text])
    approved = dict(operation="attachment", binding=binding, message_id=msg.id, index=index,
                    subject=summary["subject"], sender=summary["from"], date=summary["date"],
                    sha256=hashlib.sha256(item.content).hexdigest(), **info)
    if any(len(approved[k] or "") > 512 for k in ("subject", "sender", "date")):
        raise Unavailable()
    return approved, item.content


def handle(service, operation, args, caller, local_id):
    attachment = operation in ("prepare_attachment", "attachment_status")
    if attachment and not describe(service.policy)["attachment_originals"]:
        raise PolicyError("Original files are disabled. Check policy.")
    if not attachment and not describe(service.policy)["exceptions"]["enabled"]:
        raise PolicyError("Historical access is not available. Check policy.")
    azure = caller is not None
    approvals = Approvals.configured(azure=azure)
    trust = Trust.configured(approvals, azure=azure)
    if not caller and not local_id:
        raise Unavailable()
    principal = ["local", local_id] if caller is None else ["aad", caller.lower()]
    if operation == "prepare_exception":
        return approvals.prepare(principal, scope(service.policy, **args), trust.signer()), None
    if operation == "prepare_attachment":
        approved, _ = _original(service, **args)
        return approvals.prepare(principal, approved, trust.signer()), None
    key = args.get("request_id")
    if not isinstance(key, str) or not re.fullmatch("[a-zA-Z0-9_-]{32}", key):
        raise UserError()
    status, expires = approvals.claim(principal, key, trust.anchors(),
                                      operation="attachment" if attachment else "history")
    if expires is None:
        return dict(status=status), None
    if attachment:
        approved, data = _original(service, status["message_id"], status["attachment_id"])
        if approved != status or time.time() >= expires:
            raise Unavailable()
        result = {k: approved[k] for k in ("name", "content_type", "size", "sha256")}
        result["content_base64"] = base64.b64encode(data).decode("ascii")
        return dict(status="completed", attachment=result), expires
    return _execute(service, status, expires), expires
