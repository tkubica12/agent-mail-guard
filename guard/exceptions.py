"""Bounded historical archive search sessions and one-time original files. Never transferable."""

import base64
import hashlib
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from http.client import HTTPException

from approval_kit import Unavailable, digest
from approval_kit.proof import timestamp

from .approval import NotConfigured, client, trust
from .detector import detector_mode
from .documents import MAX_FILE, converter_mode, native_version, valid_id
from .imap import ImapBackend
from .model import UserError
from .query import parse_query
from .quota import FIELDS
from .service import Guard, _id, _string, received

TOKEN_ID = r"[a-zA-Z0-9_-]{32}"
MAX_ACTIVE_GRANTS = 16
_UNSET = object()


class PolicyError(Exception):
    """Only fixed, actionable messages may be returned to a caller."""


class ExpiredApproval(Exception):
    """The approval window elapsed before the grant could be committed."""


def enabled():
    return os.getenv("MAIL_EXCEPTIONS") == "true"


def _exception_limits(policy):
    active = enabled() and policy.max_age_days > 0 and policy.access == "read"
    days = int(os.getenv("MAIL_EXCEPTION_MAX_DAYS", "36500")) if active else 36500
    minutes = int(os.getenv("MAIL_EXCEPTION_MAX_MINUTES", "60")) if active else 60
    searches = int(os.getenv("MAIL_EXCEPTION_MAX_SEARCHES", "25")) if active else 25
    reads = int(os.getenv("MAIL_EXCEPTION_MAX_READS", "15")) if active else 15
    raw_previews = int(os.getenv("MAIL_EXCEPTION_MAX_PREVIEWS", "10")) if active else 10
    if (not 1 <= days <= 36500 or not 1 <= minutes <= 60 or not 1 <= searches <= 25
            or not 1 <= reads <= 15 or not 0 <= raw_previews <= 10):
        raise ValueError("Invalid exception limits")
    previews = raw_previews if policy.attachments else 0
    return dict(enabled=active, max_days=days, max_minutes=minutes,
                max_searches=searches, max_reads=reads, max_previews=previews)


def _binding(policy, limits):
    backend = os.environ["MAIL_BACKEND"]
    if backend not in ("imap", "gmail"):
        raise ValueError("Invalid backend")
    return digest([asdict(policy), limits, backend, detector_mode(), os.environ["MAIL_MAILBOX_ID"]])


def _principal(caller, local_id):
    if not (local_id if caller is None else caller):
        raise Unavailable()
    return ["local", local_id] if caller is None else ["aad", caller.lower()]


def _lease_store_and_key(azure, principal):
    try:
        anchors = trust(azure=azure)
        mailbox_id = os.environ["MAIL_MAILBOX_ID"]
    except (KeyError, ValueError, OSError):
        raise NotConfigured("Approval configuration unavailable") from None
    caller_digest = digest(principal)
    key = "leases-" + digest(["history-leases-v1", anchors.binding, anchors.client_id,
                              anchors.email, mailbox_id, caller_digest])
    return anchors.store, key, caller_digest


def _public_grant(lease):
    return dict(
        grant_id=lease["grant_id"],
        start_date=lease["start_date"],
        end_date=lease["end_date"],
        expires_at=timestamp(lease["expires_at"]),
        remaining_searches=lease["remaining_searches"],
        remaining_reads=lease["remaining_reads"],
        remaining_previews=lease["remaining_previews"],
        reason=lease["reason"],
    )


def _valid_lease(lease, *, grant_id, caller_digest, binding, now):
    if not isinstance(lease, dict):
        return False
    required = {"grant_id", "caller_digest", "start_date", "end_date", "expires_at",
                "remaining_searches", "remaining_reads", "remaining_previews", "reason", "binding"}
    if lease.keys() != required:
        return False
    if (lease["grant_id"] != grant_id or not re.fullmatch(TOKEN_ID, grant_id)
            or lease["caller_digest"] != caller_digest or lease["binding"] != binding):
        return False
    if (type(lease["expires_at"]) is not int or now >= lease["expires_at"]
            or not isinstance(lease["reason"], str)):
        return False
    for field in ("remaining_searches", "remaining_reads", "remaining_previews"):
        if type(lease[field]) is not int or lease[field] < 0:
            return False
    try:
        start, end = _day(lease["start_date"]), _day(lease["end_date"])
    except PolicyError:
        return False
    return start < end


def _active_grants(policy, limits, *, azure, caller, local_id):
    if not limits["enabled"] or not (local_id if caller is None else caller):
        return []
    try:
        principal = _principal(caller, local_id)
        current_binding = _binding(policy, limits)
        store, key, caller_digest = _lease_store_and_key(azure, principal)
        data = store.read(key)
    except (KeyError, ValueError, OSError, sqlite3.Error, HTTPException):
        return []
    if not isinstance(data, dict):
        return []
    now = time.time()
    grants = []
    for grant_id, lease in data.items():
        if _valid_lease(lease, grant_id=grant_id, caller_digest=caller_digest,
                        binding=current_binding, now=now):
            grants.append(_public_grant(lease))
    grants.sort(key=lambda item: (item["expires_at"], item["grant_id"]))
    return grants


def describe(policy, *, azure=None, caller=None, local_id=None):
    limits = _exception_limits(policy)
    active = limits["enabled"]
    originals = policy.originals and policy.access == "read"
    if azure is not None and (active or originals):
        client(azure=azure)
    grants = _active_grants(policy, limits, azure=bool(azure), caller=caller, local_id=local_id) if azure is not None else []
    return dict(access=policy.access, max_age_days=policy.max_age_days, max_results=policy.max_results,
                max_chars=policy.max_chars, max_mb=policy.max_mb,
                attachments=False,  # inventory only; never file bytes
                attachment_previews=policy.attachments and policy.access == "read",
                attachment_originals=originals,
                attachment_max_bytes=min(MAX_FILE, policy.max_mb * 1024 * 1024),
                daily={k: int(os.environ["MAIL_DAILY_" + k.upper()]) for k in FIELDS
                       if "MAIL_DAILY_" + k.upper() in os.environ},
                exceptions=dict(**limits, active_grants=grants))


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


def _reason(value):
    if not isinstance(value, str) or any(unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in value):
        raise PolicyError("Provide a short reason of 3-240 characters without control characters.")
    cleaned = value.strip()
    if not 3 <= len(cleaned) <= 240:
        raise PolicyError("Provide a short reason of 3-240 characters without control characters.")
    return cleaned


def _bounded_int(value, low, high, message):
    if type(value) is not int or not low <= value <= high:
        raise PolicyError(message)
    return value


def scope(policy, start_date=None, end_date=None, duration_minutes=_UNSET,
          max_searches=_UNSET, max_reads=_UNSET, max_previews=_UNSET, reason=None):
    limits = _exception_limits(policy)
    if not limits["enabled"]:
        raise PolicyError("Historical access is not available. Check policy.")
    start, end = _day(start_date), _day(end_date)
    today_utc = datetime.fromtimestamp(time.time(), timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    cutoff = today_utc - timedelta(days=policy.max_age_days)
    if start.year < 1971 or not start < end <= cutoff or (end - start).days > limits["max_days"]:
        raise PolicyError(f"Use 1-{limits['max_days']} full UTC days since 1971 before the normal age window; end exclusive.")
    if duration_minutes is _UNSET:
        duration_minutes = min(15, limits["max_minutes"])
    if max_searches is _UNSET:
        max_searches = min(10, limits["max_searches"])
    if max_reads is _UNSET:
        max_reads = min(5, limits["max_reads"])
    if max_previews is _UNSET:
        max_previews = min(3, limits["max_previews"])
    duration_minutes = _bounded_int(duration_minutes, 1, limits["max_minutes"],
                                    f"Set duration_minutes between 1 and {limits['max_minutes']}.")
    max_searches = _bounded_int(max_searches, 1, limits["max_searches"],
                                f"Set max_searches between 1 and {limits['max_searches']}.")
    max_reads = _bounded_int(max_reads, 1, limits["max_reads"],
                             f"Set max_reads between 1 and {limits['max_reads']}.")
    max_previews = _bounded_int(max_previews, 0, limits["max_previews"],
                                f"Set max_previews between 0 and {limits['max_previews']}.")
    cleaned_reason = _reason(reason)
    binding = _binding(policy, limits)
    return dict(start_date=start_date, end_date=end_date, duration_minutes=duration_minutes,
                max_searches=max_searches, max_reads=max_reads, max_previews=max_previews,
                reason=cleaned_reason, binding=binding)


def _validate_gmail_query(query: str) -> str:
    in_quote = False
    stack = []
    closing = {"(": ")", "{": "}"}
    for ch in query:
        if in_quote:
            # Gmail search phrases do not use backslash escapes; reject '\' inside
            # quotes so no parser can desync on quote boundaries.
            if ch == "\\":
                raise UserError()
            if ch == '"':
                in_quote = False
        else:
            if ch == '"':
                in_quote = True
            elif ch in closing:
                stack.append(closing[ch])
            elif ch in (")", "}"):
                if not stack or stack.pop() != ch:
                    raise UserError()
    if in_quote or stack:
        raise UserError()
    return query


def _consume_budget(policy, *, azure, principal, grant_id, field):
    limits = _exception_limits(policy)
    if not limits["enabled"]:
        raise PolicyError("Historical access is not available. Check policy.")
    if field == "remaining_previews" and (not policy.attachments or limits["max_previews"] == 0):
        raise PolicyError("Attachment previews are disabled. Check policy.")
    if not isinstance(grant_id, str) or not re.fullmatch(TOKEN_ID, grant_id):
        raise UserError()
    current_binding = _binding(policy, limits)
    store, key, caller_digest = _lease_store_and_key(azure, principal)
    if store.read(key) is None:
        raise Unavailable()

    def decrement(current):
        if not isinstance(current, dict):
            raise Unavailable()
        now = time.time()
        lease = current.get(grant_id)
        if not _valid_lease(lease, grant_id=grant_id, caller_digest=caller_digest,
                            binding=current_binding, now=now):
            raise Unavailable()
        if lease[field] <= 0:
            label = {"remaining_searches": "search", "remaining_reads": "read",
                     "remaining_previews": "preview"}[field]
            raise PolicyError(f"Archive session {label} budget exhausted. "
                              "Revoke the session or prepare a new historical request.")
        updated = {gid: item for gid, item in current.items()
                   if isinstance(item, dict) and type(item.get("expires_at")) is int and now < item["expires_at"]}
        updated[grant_id] = dict(lease, **{field: lease[field] - 1})
        return updated

    updated = store.update(key, decrement, {})
    return updated[grant_id]


def _prepare_lease(policy, approved, request_expires, *, azure, principal):
    fields = {k: approved[k] for k in (
        "start_date", "end_date", "duration_minutes",
        "max_searches", "max_reads", "max_previews", "reason",
    )}
    try:
        expected = scope(policy, **fields)
    except PolicyError:
        raise Unavailable() from None
    if approved != expected or time.time() >= request_expires:
        raise Unavailable()
    store, key, caller_digest = _lease_store_and_key(azure, principal)
    now = int(time.time())
    grant_id = secrets.token_urlsafe(24)
    lease = dict(
        grant_id=grant_id,
        caller_digest=caller_digest,
        start_date=fields["start_date"],
        end_date=fields["end_date"],
        expires_at=now + fields["duration_minutes"] * 60,
        remaining_searches=fields["max_searches"],
        remaining_reads=fields["max_reads"],
        remaining_previews=fields["max_previews"],
        reason=expected["reason"],
        binding=expected["binding"],
    )

    def commit():
        def save(current):
            current_now = time.time()
            if current_now >= request_expires:
                raise ExpiredApproval()
            updated = {}
            if isinstance(current, dict):
                for gid, item in current.items():
                    if isinstance(item, dict) and type(item.get("expires_at")) is int and current_now < item["expires_at"]:
                        updated[gid] = item
            if len(updated) >= MAX_ACTIVE_GRANTS:
                oldest = min(updated, key=lambda gid: updated[gid]["expires_at"])
                updated.pop(oldest)
            updated[grant_id] = lease
            return updated

        store.update(key, save, {})

    return dict(status="approved", grant=_public_grant(lease)), request_expires, commit


def _search_archive(service, args, *, azure, principal):
    grant_id = args.get("grant_id")
    if not isinstance(grant_id, str) or not re.fullmatch(TOKEN_ID, grant_id):
        raise UserError()
    query = _string(args.get("query", ""), 2048)
    page_token = _string(args.get("page_token", ""), 4096)
    max_results = args.get("max_results", min(20, service.policy.max_results))
    if type(max_results) is not int:
        raise UserError()
    if not 1 <= max_results <= service.policy.max_results:
        raise PolicyError("Outside policy limits. Check policy and reduce the requested size.")
    backend = os.environ["MAIL_BACKEND"]
    if backend == "gmail":
        _validate_gmail_query(query)
    elif backend == "imap":
        parse_query(query)
    else:
        raise ValueError("Invalid backend")
    lease = _consume_budget(service.policy, azure=azure, principal=principal,
                            grant_id=grant_id, field="remaining_searches")
    start, end = _day(lease["start_date"]), _day(lease["end_date"])
    if backend == "gmail":
        dates = f"after:{int(start.timestamp()) - 1} before:{int(end.timestamp())}"
        provider_query = f"{dates} ({query})" if query else dates
        page = service.provider.search(provider_query, max_results, page_token)
    elif isinstance(service.provider, ImapBackend):
        page = service.provider.search(query, max_results, page_token, utc_window=(start, end))
    else:
        dates = f"after:{(start - timedelta(days=1)).date()} before:{(end + timedelta(days=1)).date()}"
        provider_query = f"{dates} ({query})" if query else dates
        page = service.provider.search(provider_query, max_results, page_token)
    archive_policy = replace(service.policy, max_age_days=0, attachments=False,
                             originals=False, original_links=False)
    guard = Guard(service.provider, archive_policy, service.detector)
    emails = []
    for msg in page.messages[:max_results]:
        stamp = received(msg)
        if not stamp or not start <= stamp < end or not archive_policy.allows(msg):
            continue
        emails.append(guard._release(msg)[0])
    return dict(count=len(emails), withheld=sum(bool(e.get("security_withheld")) for e in emails),
                emails=emails, next_page_token=page.next_page_token, grant=_public_grant(lease))


def _read_archive(service, args, *, azure, principal):
    grant_id = args.get("grant_id")
    if not isinstance(grant_id, str) or not re.fullmatch(TOKEN_ID, grant_id):
        raise UserError()
    message_id = _id(args.get("message_id", ""))
    max_chars = args.get("max_chars", min(20000, service.policy.max_chars))
    if type(max_chars) is not int:
        raise UserError()
    low = min(500, service.policy.max_chars)
    if not low <= max_chars <= service.policy.max_chars:
        raise PolicyError("Outside policy limits. Check policy and reduce the requested size.")
    lease = _consume_budget(service.policy, azure=azure, principal=principal,
                            grant_id=grant_id, field="remaining_reads")
    start, end = _day(lease["start_date"]), _day(lease["end_date"])
    allow_previews = bool(service.policy.attachments and lease["remaining_previews"] > 0)
    archive_policy = replace(service.policy, max_age_days=0, attachments=allow_previews,
                             originals=False, original_links=False)
    guard = Guard(service.provider, archive_policy, service.detector)
    with guard._message(message_id) as msg:
        stamp = received(msg)
        if not stamp or not start <= stamp < end or not archive_policy.allows(msg):
            raise PolicyError("Message outside the approved archive window or policy.")
        result = guard.read_result(msg, max_chars)
    result["grant"] = _public_grant(lease)
    return result


def _preview_archive(service, args, *, azure, principal):
    grant_id = args.get("grant_id")
    if not isinstance(grant_id, str) or not re.fullmatch(TOKEN_ID, grant_id):
        raise UserError()
    message_id = _id(args.get("message_id", ""))
    attachment_id = args.get("attachment_id")
    member_id = args.get("member_id")
    if not valid_id(attachment_id) or (member_id is not None and not valid_id(member_id)):
        raise UserError()
    max_chars = args.get("max_chars", min(20000, service.policy.max_chars))
    if type(max_chars) is not int:
        raise UserError()
    low = min(500, service.policy.max_chars)
    if not low <= max_chars <= service.policy.max_chars:
        raise PolicyError("Outside policy limits. Check policy and reduce the requested size.")
    lease = _consume_budget(service.policy, azure=azure, principal=principal,
                            grant_id=grant_id, field="remaining_previews")
    start, end = _day(lease["start_date"]), _day(lease["end_date"])
    archive_policy = replace(service.policy, max_age_days=0, attachments=True,
                             originals=False, original_links=False)
    guard = Guard(service.provider, archive_policy, service.detector)

    def check_window(msg):
        stamp = received(msg)
        if not stamp or not start <= stamp < end or not archive_policy.allows(msg):
            raise PolicyError("Message outside the approved archive window or policy.")

    result = guard._document(message_id, attachment_id, member_id, max_chars, allow=check_window)[0]
    result["grant"] = _public_grant(lease)
    return result


def _revoke_archive(policy, args, *, azure, principal):
    limits = _exception_limits(policy)
    if not limits["enabled"]:
        raise PolicyError("Historical access is not available. Check policy.")
    revoke_all = args.get("all", False)
    grant_id = args.get("grant_id")
    if type(revoke_all) is not bool:
        raise UserError()
    if revoke_all:
        if grant_id is not None:
            raise UserError()
    elif not isinstance(grant_id, str) or not re.fullmatch(TOKEN_ID, grant_id):
        raise UserError()
    store, key, caller_digest = _lease_store_and_key(azure, principal)
    if store.read(key) is None:
        result = dict(status="revoked", revoked=0)
        if grant_id is not None:
            result["grant_id"] = grant_id
        return result
    removed = [0]

    def remove(current):
        now = time.time()
        active = {}
        if isinstance(current, dict):
            for gid, lease in current.items():
                if isinstance(lease, dict) and type(lease.get("expires_at")) is int and now < lease["expires_at"]:
                    active[gid] = lease
        if revoke_all:
            removed[0] = sum(1 for lease in active.values() if lease.get("caller_digest") == caller_digest)
            return {gid: lease for gid, lease in active.items() if lease.get("caller_digest") != caller_digest}
        target = active.get(grant_id)
        if target and target.get("caller_digest") == caller_digest:
            removed[0] = 1
            active.pop(grant_id)
        else:
            removed[0] = 0
        return active

    store.update(key, remove, {})
    result = dict(status="revoked", revoked=removed[0])
    if grant_id is not None:
        result["grant_id"] = grant_id
    return result


def _original(service, message_id, attachment_id):
    _, selected = service._document(message_id, attachment_id, None, service.policy.max_chars, original=True)
    if selected is None:
        raise Unavailable()
    msg, summary, index, info, item = selected
    converter = os.getenv("MAIL_CONVERTER_URL")
    if version := native_version():
        converter = ["native", version]
    elif "MAIL_CONVERTER_PACKAGES" in os.environ:
        converter = ["isolated", os.environ["MAIL_CONVERTER_PACKAGES"], converter_mode()]
    binding = digest([asdict(service.policy), describe(service.policy), os.environ["MAIL_BACKEND"],
                      os.environ["MAIL_MAILBOX_ID"], detector_mode(), converter,
                      os.getenv("MAIL_CONVERTER_RESOURCE"), msg.id, msg.subject, msg.sender, msg.date, msg.text])
    approved = dict(operation="attachment", binding=binding, message_id=msg.id, index=index,
                    subject=summary["subject"], sender=summary["from"], date=summary["date"],
                    sha256=hashlib.sha256(item.content).hexdigest(), **info)
    if any(len(approved[k] or "") > 512 for k in ("subject", "sender", "date")):
        raise Unavailable()
    return approved, item.content


def handle(service, operation, args, caller, local_id, collection):
    attachment = operation in ("prepare_attachment", "attachment_status")
    policy = service.policy if service is not None else None
    if attachment and not describe(policy)["attachment_originals"]:
        raise PolicyError("Original files are disabled. Check policy.")
    if not attachment and not _exception_limits(policy)["enabled"]:
        raise PolicyError("Historical access is not available. Check policy.")
    principal = _principal(caller, local_id)
    azure = caller is not None
    if operation == "exception_search":
        return _search_archive(service, args, azure=azure, principal=principal), None, None
    if operation == "exception_read":
        return _read_archive(service, args, azure=azure, principal=principal), None, None
    if operation == "exception_attachment_preview":
        return _preview_archive(service, args, azure=azure, principal=principal), None, None
    if operation == "revoke_exception":
        return _revoke_archive(policy, args, azure=azure, principal=principal), None, None
    approvals = client(azure=azure, collection=collection)
    kind = "attachment" if attachment else "history"
    if operation in ("prepare_exception", "prepare_attachment"):
        approved = _original(service, **args)[0] if attachment else scope(policy, **args)
        return approvals.prepare(principal, approved, operation=kind, purpose=kind), None, None
    key = args.get("request_id")
    if not isinstance(key, str) or not re.fullmatch(TOKEN_ID, key):
        raise UserError()
    status, expires = approvals.claim(principal, key, operation=kind, purpose=kind)
    if expires is None:
        return dict(status=status), None, None
    if attachment:
        approved, data = _original(service, status["message_id"], status["attachment_id"])
        if approved != status or time.time() >= expires:
            raise Unavailable()
        result = {k: approved[k] for k in ("name", "content_type", "size", "sha256")}
        result["content_base64"] = base64.b64encode(data).decode("ascii")
        return dict(status="completed", attachment=result), expires, None
    return _prepare_lease(policy, status, expires, azure=azure, principal=principal)
