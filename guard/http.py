"""Only fixed public errors leave the boundary, including in logs."""

import json
import logging

from .model import NotFound, StaleCursor, SyncUnavailable, UserError
from .quota import Exceeded, configured_quota
from .service import configured

MAX_REQUEST = 16 * 1024
ROUTES = {
    "sync": {"cursor", "max_results"},
    "search": {"query", "max_results", "page_token"},
    "read": {"message_id", "max_chars"},
    "attachments": {"message_id", "include_inline_images", "max_mb"},
}


def dispatch(operation: str, raw: bytes, *, caller: str | None = None) -> tuple[int, dict]:
    if operation not in ROUTES:
        return 404, {"error": "Unknown operation."}
    if len(raw) > MAX_REQUEST:
        return 413, {"error": "Request too large."}
    try:
        args = json.loads(raw.decode("utf-8"))
        if not isinstance(args, dict) or args.keys() - ROUTES[operation]:
            raise ValueError()
        if operation in ("read", "attachments") and "message_id" not in args:
            raise ValueError()
    except (ValueError, RecursionError):
        return 400, {"error": "Invalid JSON request."}
    try:
        quota = configured_quota(caller)
        if quota:
            quota.charge(operations=1)
    except Exceeded:
        return 429, {"error": "Daily limit reached."}
    except Exception:
        logging.error("Quota unavailable")
        return 503, {"error": "Quota unavailable."}
    try:
        service = configured()
        result = getattr(service, operation)(**args)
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
            quota.charge(messages=result.get("count", 1), bytes=len(json.dumps(result).encode()))
        except Exceeded:
            return 429, {"error": "Daily limit reached."}
        except Exception:
            logging.error("Quota unavailable")
            return 503, {"error": "Quota unavailable."}
    return 200, result
