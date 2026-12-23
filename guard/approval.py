"""Guard-owned approval state and the enrollment-only channel from Agent Approval Kit."""

import json
import logging
import os
import re
import secrets
from pathlib import Path

from approval_kit import Client, SlowDown, Trust, Unavailable

from .azure import managed_identity_token
from .quota import BlobStore, SQLiteStore

MAX_ENROLLMENT = 16 * 1024
RESOURCE = r"(?:api://)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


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


def enrollment_response(raw, *, azure):
    if len(raw) > MAX_ENROLLMENT:
        return 413, {"error": "Request too large."}
    try:
        args = json.loads(raw.decode("utf-8"))
        if (not isinstance(args, dict) or args.keys() - {"challenge", "id_token", "registration"}
                or not {"challenge", "id_token"} <= args.keys()
                or "registration" in args and not isinstance(args["registration"], dict)):
            raise ValueError()
    except (ValueError, RecursionError):
        return 400, {"error": "Invalid enrollment request."}
    try:
        return 200, trust(azure=azure).sync(**args)
    except SlowDown:
        return 429, {"error": "Enrollment rate limited."}
    except Unavailable:
        return 403, {"error": "Enrollment rejected."}
    except Exception:
        logging.error("Owner enrollment unavailable")
        return 503, {"error": "Enrollment unavailable."}
