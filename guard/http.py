"""Only fixed public errors leave the boundary, including in logs."""

import json
import logging
import os
import time
from contextlib import nullcontext

from approval_kit import Busy, SlowDown, Unavailable

from . import documents, exceptions
from .approval import Collection, NotConfigured, PollUnavailable, ReevaluationUnavailable
from .model import NotFound, RateLimited, StaleCursor, SyncUnavailable, UserError
from .quota import Exceeded, configured_quota
from .service import Policy, configured

MAX_REQUEST = 16 * 1024
HISTORY = (
    "prepare_exception",
    "exception_status",
    "exception_search",
    "exception_read",
    "exception_attachment_preview",
    "revoke_exception",
)
ARCHIVE_READ = (
    "exception_search",
    "exception_read",
    "exception_attachment_preview",
)
ROUTES = {
    "policy": set(),
    "prepare_exception": {
        "start_date", "end_date", "duration_minutes",
        "max_searches", "max_reads", "max_previews", "reason",
    },
    "exception_status": {"request_id"},
    "exception_search": {"grant_id", "query", "max_results", "page_token"},
    "exception_read": {"grant_id", "message_id", "max_chars"},
    "exception_attachment_preview": {"grant_id", "message_id", "attachment_id", "member_id", "max_chars"},
    "revoke_exception": {"grant_id", "all"},
    "prepare_attachment": {"message_id", "attachment_id"},
    "attachment_status": {"request_id"},
    "attachment_preview": {"message_id", "attachment_id", "member_id", "max_chars"},
    "attachment_previews": {"message_id", "attachment_ids", "max_chars"},
    "sync": {"cursor", "max_results"},
    "search": {"query", "max_results", "page_token"},
    "read": {"message_id", "max_chars"},
    "attachments": {"message_id", "include_inline_images", "max_mb"},
}


def dispatch(operation: str, raw: bytes, *, caller: str | None = None, local_id: str | None = None) -> tuple[int, dict]:
    if operation not in ROUTES or (operation in HISTORY and not exceptions.enabled()):
        return 404, {"error": "Unknown operation."}
    collection = Collection() if operation in ("exception_status", "attachment_status") else None
    code, result = _dispatch(operation, raw, caller, local_id, collection)
    if (collection and (caller or local_id)
            and (operation != "attachment_status" or os.getenv("MAIL_ATTACHMENT_ORIGINALS") == "true")):
        collection.log(code, result.get("status"))
    return code, result


def _dispatch(operation, raw, caller, local_id, collection):
    historical = operation in HISTORY
    original = operation in ("prepare_attachment", "attachment_status")
    revoke = operation == "revoke_exception"
    batch = operation == "attachment_previews"
    if len(raw) > MAX_REQUEST:
        return 413, {"error": "Request too large."}
    try:
        args = json.loads(raw.decode("utf-8"))
        if not isinstance(args, dict) or args.keys() - ROUTES[operation]:
            raise ValueError()
        if operation in ("read", "attachments", "attachment_preview", "prepare_attachment",
                         "exception_read", "exception_attachment_preview") and "message_id" not in args:
            raise ValueError()
        if operation in ("prepare_attachment", "attachment_preview",
                         "exception_attachment_preview") and "attachment_id" not in args:
            raise ValueError()
        if operation in ("exception_search", "exception_read",
                         "exception_attachment_preview") and "grant_id" not in args:
            raise ValueError()
        if batch and (not {"message_id", "attachment_ids"} <= args.keys() or
                      "max_chars" in args and type(args["max_chars"]) is not int):
            raise ValueError()
    except (ValueError, RecursionError):
        return 400, {"error": "Invalid JSON request."}
    if operation == "policy":
        try:
            policy = exceptions.describe(Policy.from_env(), azure=caller is not None,
                                         caller=caller, local_id=local_id)
            if policy["attachment_previews"]:
                policy["attachment_preview_batch"] = dict(max_files=documents.MAX_BATCH,
                                                          max_chars=policy["max_chars"], max_bytes=documents.MAX_OUTPUT)
            return 200, policy
        except (KeyError, ValueError):
            return 503, {"error": "Policy unavailable."}
    if batch:
        try:
            service = configured()
            units, _ = service.preview_budget(**args)
        except UserError:
            return 400, {"error": "Invalid operation arguments."}
        except NotFound:
            return 404, {"error": "Unknown operation."}
        except (ValueError, KeyError, ImportError):
            logging.error("Mail configuration unavailable")
            return 503, {"error": "Policy unavailable."}
    quota = None
    if not revoke:
        try:
            with collection.measure("quota") if collection else nullcontext():
                quota = configured_quota(caller)
                if quota:
                    if batch:
                        quota.charge(operations=units, messages=units)
                    else:
                        quota.charge(operations=1)
        except Exceeded:
            return 429, {"error": "Daily limit reached."}
        except Exception:
            logging.error("Quota unavailable")
            return 503, {"error": "Quota unavailable."}
    expires = None
    commit = None
    try:
        if historical or original:
            service = configured(allow_retries=operation in ARCHIVE_READ)
            result, expires, commit = exceptions.handle(service, operation, args, caller, local_id, collection)
        else:
            if not batch:
                service = configured()
            if exceptions.enabled():
                exceptions.check_limits(service.policy, operation, args)
            result = getattr(service, operation)(**args)
            if exceptions.enabled():
                if operation == "read" and result.get("security_category") == "restricted":
                    raise exceptions.PolicyError("Message outside policy. Check the age window and access restrictions.")
                if operation == "search" and service.policy.max_age_days:
                    result["scope_note"] = ("Results are limited to the last "
                                            f"{service.policy.max_age_days} days. Older mail is excluded.")
    except exceptions.PolicyError as exc:
        return 422, {"error": str(exc)}
    except NotConfigured:
        logging.error("Approval configuration unavailable")
        return 503, {"error": "Approval unavailable. No access granted."}
    except Busy:
        return 409, {"error": "Another request is active. Wait for it to finish."}
    except SlowDown:
        return 429, {"error": "Request rate limited. Wait before retrying."}
    except RateLimited:
        return 429, {"error": "Mail provider rate limited. Wait before retrying."}
    except PollUnavailable:
        return 503, {"error": "approval_poll_unavailable"}
    except ReevaluationUnavailable:
        return 503, {"error": "approval_reevaluation_unavailable"}
    except Unavailable:
        return 404, {"error": "Request unavailable. No access granted."}
    except UserError:
        return 400, {"error": "Invalid operation arguments."}
    except StaleCursor:
        return 409, {"error": "Sync window expired. Restart from the last completed window or rescan."}
    except SyncUnavailable:
        return 503, {"error": "Sync incomplete. Keep the previous cursor."}
    except NotFound:
        return 404, {"error": "Message unavailable. Search again."}
    except Exception:
        logging.error("Mail operation failed")
        return 502, {"error": "Mail service unavailable."}
    if quota:
        try:
            status_only = operation == "attachment_status" and "attachment" not in result
            no_messages = operation in ("prepare_exception", "exception_status")
            messages = 0 if batch or no_messages or status_only else 1
            with collection.measure("quota") if collection else nullcontext():
                quota.charge(messages=result.get("count", messages), bytes=len(json.dumps(result).encode()))
        except Exceeded:
            return 429, {"error": "Daily limit reached."}
        except Exception:
            logging.error("Quota unavailable")
            return 503, {"error": "Quota unavailable."}
    if collection and result.get("status") == "pending":
        expires = collection.deadline
    if expires is not None and time.time() >= expires:
        return 200, {"status": "expired"}
    if commit is not None:
        try:
            with collection.measure("store") if collection else nullcontext():
                commit()
        except exceptions.ExpiredApproval:
            return 200, {"status": "expired"}
        except Exception:
            logging.error("Mail operation failed")
            return 502, {"error": "Mail service unavailable."}
    return 200, result
