"""Only fixed public errors leave the boundary, including in logs."""

import json
import logging

from .model import NotFound, UserError
from .service import configured

MAX_REQUEST = 16 * 1024
ROUTES = {
    "search": {"query", "max_results", "page_token"},
    "read": {"message_id", "max_chars"},
    "attachments": {"message_id", "include_inline_images", "max_mb"},
}


def dispatch(operation: str, raw: bytes) -> tuple[int, dict]:
    if operation not in ROUTES:
        return 404, {"error": "Unknown operation."}
    if len(raw) > MAX_REQUEST:
        return 413, {"error": "Request too large."}
    try:
        args = json.loads(raw.decode("utf-8"))
        if not isinstance(args, dict) or args.keys() - ROUTES[operation]:
            raise ValueError()
        if operation != "search" and "message_id" not in args:
            raise ValueError()
    except (ValueError, RecursionError):
        return 400, {"error": "Invalid JSON request."}
    try:
        service = configured()
        return 200, getattr(service, operation)(**args)
    except UserError:
        return 400, {"error": "Invalid operation arguments."}
    except NotFound:
        return 404, {"error": "Message unavailable. Search again."}
    except Exception:
        logging.error("Mail operation failed")
        return 502, {"error": "Mail service unavailable."}
