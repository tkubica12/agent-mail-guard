"""Guard-owned approval state and the enrollment-only channel from Agent Approval Kit."""

import json
import logging
import os
import re
import secrets
import sqlite3
import time
from http.client import HTTPException
from pathlib import Path

from approval_kit import Busy, Client, SlowDown, Trust, Unavailable

from .azure import managed_identity_token
from .quota import BlobStore, SQLiteStore

MAX_ENROLLMENT = 16 * 1024
RESOURCE = r"(?:api://)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
LOGGER = logging.getLogger(__name__)


class NotConfigured(ValueError):
    """Approval configuration is missing or invalid."""


def local_token(setting, *, create=False):
    path = Path(os.environ[setting])
    if not path.is_absolute() or path.is_symlink():
        raise NotConfigured("Invalid approval token path")
    if create:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(secrets.token_urlsafe(32))
    token = path.read_text(encoding="ascii").rstrip("\r\n")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise NotConfigured("Invalid approval token")
    return token


def trust(*, azure):
    origin = os.environ["MAIL_APPROVAL_ORIGIN"]
    if azure:
        if not origin.startswith("https://"):
            raise NotConfigured("HTTPS approval origin required")
        store = BlobStore(os.environ["MAIL_APPROVAL_TRUST_BLOB_URL"])
    else:
        store = SQLiteStore(os.environ["MAIL_APPROVAL_TRUST_DB"])
    return Trust(store, origin=origin, audience=os.environ["MAIL_APPROVAL_AUDIENCE"],
                 app_id=os.environ["MAIL_APPROVAL_APP_ID"], owner=os.environ["MAIL_APPROVAL_OWNER"],
                 client_id=os.environ["MAIL_APPROVAL_GOOGLE_CLIENT_ID"], email=os.environ["MAIL_APPROVAL_OWNER_EMAIL"])


def client(*, azure):
    try:
        anchors = trust(azure=azure)
        if azure:
            resource = os.environ["MAIL_APPROVAL_API_RESOURCE"]
            if not re.fullmatch(RESOURCE, resource):
                raise NotConfigured("Invalid approval API resource")

            def token():
                return managed_identity_token(resource)

            base_url = None
        else:
            token = local_token("MAIL_APPROVAL_API_TOKEN_FILE")
            base_url = os.getenv("MAIL_APPROVAL_BASE_URL")
        return Client(anchors, token=token, base_url=base_url, resource_type="mailbox",
                      resource_id=os.environ["MAIL_MAILBOX_ID"])
    except (KeyError, ValueError, OSError):
        raise NotConfigured("Approval configuration unavailable") from None


def _enroll(raw, *, azure):
    if len(raw) > MAX_ENROLLMENT:
        return "request", "invalid", 413, {"error": "Request too large."}
    try:
        args = json.loads(raw.decode("utf-8"))
        if (not isinstance(args, dict) or args.keys() - {"challenge", "id_token", "registration"}
                or not {"challenge", "id_token"} <= args.keys()
                or "registration" in args and not isinstance(args["registration"], dict)):
            raise ValueError()
    except (ValueError, RecursionError):
        return "request", "invalid", 400, {"error": "Invalid enrollment request."}
    stage = "register_sync" if "registration" in args else "login_sync"
    try:
        result = trust(azure=azure).sync(**args)
        # Trust.sync returns the saved state only after the private store commits.
        if result.get("credential_id") and result.get("public_key"):
            outcome = "confirmed" if stage == "register_sync" else "existing"
        elif stage == "login_sync" and result.get("challenge"):
            outcome = "challenge"
        else:
            return stage, "error", 503, {"error": "Enrollment unavailable."}
    except SlowDown:
        return stage, "limited", 429, {"error": "Enrollment rate limited."}
    except Unavailable:
        return stage, "rejected", 403, {"error": "Enrollment rejected."}
    except (OSError, HTTPException, sqlite3.Error, Busy):
        return stage, "dependency_error", 503, {"error": "Enrollment unavailable."}
    except Exception:
        return stage, "error", 503, {"error": "Enrollment unavailable."}
    return stage, outcome, 200, result


def log_enrollment(started, diagnostic_id, status, *, stage="request", outcome="invalid"):
    if (stage not in ("request", "login_sync", "register_sync")
            or outcome not in ("challenge", "existing", "confirmed", "rejected", "limited", "invalid",
                               "dependency_error", "error")
            or type(status) is not int or status not in (200, 400, 403, 405, 413, 415, 429, 503)):
        raise ValueError("Unknown enrollment diagnostic")
    if not isinstance(diagnostic_id, str) or not re.fullmatch(r"[0-9a-f]{32}", diagnostic_id):
        diagnostic_id = None
    event = dict(event="approval.enrollment", component="guard", diagnostic_id=diagnostic_id,
                 stage=stage, outcome=outcome, http_status=status,
                 duration_ms=(time.monotonic_ns() - started) // 1_000_000)
    try:
        LOGGER.warning(json.dumps(event, separators=(",", ":")))
    except (OSError, RuntimeError):
        # A disconnected log sink cannot undo a committed key or change the response.
        pass


def enrollment_response(raw, *, azure, diagnostic_id=None):
    started = time.monotonic_ns()
    stage, outcome, status, result = _enroll(raw, azure=azure)
    log_enrollment(started, diagnostic_id, status, stage=stage, outcome=outcome)
    return status, result
