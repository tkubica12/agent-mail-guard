"""Guard-owned approval state and the enrollment-only channel from Agent Approval Kit."""

import errno
import json
import logging
import math
import os
import re
import secrets
import socket
import sqlite3
import time
from contextlib import contextmanager, nullcontext
from http.client import HTTPException, IncompleteRead
from pathlib import Path
from ssl import SSLEOFError, SSLZeroReturnError
from urllib.error import HTTPError, URLError

from approval_kit import Busy, Client, SlowDown, Trust, Unavailable
from approval_kit.client import EVALUATE
from approval_kit.proof import require

from . import poll
from .azure import managed_identity_token
from .quota import BlobStore, Exceeded, SQLiteStore

MAX_ENROLLMENT = 16 * 1024
RESOURCE = r"(?:api://)?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
LOGGER = logging.getLogger(__name__)
UNREACHABLE = (errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETRESET)


class NotConfigured(ValueError):
    """Approval configuration is missing or invalid."""


class PollUnavailable(Unavailable):
    """The task GET failed before this claim could evaluate or consume."""


class ReevaluationUnavailable(Unavailable):
    """The final exchange failed before this claim could verify or consume."""


def _emit(event):
    try:
        LOGGER.warning(json.dumps(event, separators=(",", ":")))
    except (OSError, RuntimeError, ValueError):
        # A disconnected log sink cannot undo a commit or change the response.
        pass


def _failure(exc):
    # The pinned SDK suppresses transport errors, retaining the typed context.
    cause = exc.__context__ if isinstance(exc, (Unavailable, Busy, SlowDown)) and exc.__suppress_context__ else exc
    if isinstance(cause, HTTPError):
        code = cause.code
        if type(code) is int and code in (301, 302, 303, 307, 308, 400, 401, 403, 404, 409, 429, 500, 502, 503, 504):
            return "http_error", code
        return "http_error", None
    if isinstance(cause, TimeoutError) or isinstance(cause, URLError) and isinstance(cause.reason, TimeoutError):
        return "timeout", None
    if isinstance(cause, (OSError, HTTPException)):
        return "transport", None
    if isinstance(exc, sqlite3.Error):
        return "storage_error", None
    if isinstance(exc, (Exceeded, SlowDown)):
        return "limited", None
    if isinstance(exc, Busy):
        return "busy", None
    if isinstance(exc, Unavailable):
        return "rejected", None
    return "error", None


class Collection:
    """Request-local deadline and timing for one status call."""

    def __init__(self):
        self.deadline = self.reserved_until = None
        self.lease = None
        self.reevaluate_phase = self.reevaluate_reused = None
        self.started = time.monotonic_ns()
        self.elapsed = dict.fromkeys(("quota", "store", "identity", "poll", "reevaluate"))
        self.stage = "request"
        self.failure = self.kit_http_status = None
        self.attempts = []

    @contextmanager
    def measure(self, stage):
        started = time.monotonic_ns()
        try:
            yield
        except Exception as exc:
            if self.failure is None:  # Keep the innermost failure, e.g. identity inside poll.
                self.stage = stage
                self.failure, code = _failure(exc)
                if stage in ("poll", "reevaluate"):
                    self.kit_http_status = code
            raise
        finally:
            field = "store" if stage in ("reserve", "anchor", "consume") else stage
            self.elapsed[field] = (self.elapsed[field] or 0) + time.monotonic_ns() - started

    def log(self, code, status):
        stage = self.stage
        if code == 200:
            stage = "total"
            outcome = (status if status in ("pending", "approved", "completed", "denied", "expired", "consumed")
                       else "error")
        else:
            outcome = self.failure or {400: "invalid", 404: "rejected", 409: "busy", 413: "invalid",
                                       422: "rejected", 429: "limited"}.get(code, "error")
        timings = {name + "_ms": ns // 1_000_000 if ns is not None else None for name, ns in self.elapsed.items()}
        empty = (None, None, None, None)
        first_phase, first_outcome, first_ms, reused = self.attempts[0] if self.attempts else empty
        retry_phase, retry_outcome, retry_ms, _ = self.attempts[-1] if len(self.attempts) >= 2 else empty
        _emit(dict(event="approval.status", component="guard", stage=stage, outcome=outcome,
                   http_status=code, kit_http_status=self.kit_http_status,
                   attempts=len(self.attempts), reused=reused,
                   first_phase=first_phase, first_outcome=first_outcome, first_ms=first_ms,
                   retry_phase=retry_phase, retry_outcome=retry_outcome, retry_ms=retry_ms,
                   reevaluate_phase=self.reevaluate_phase, reevaluate_reused=self.reevaluate_reused,
                   recovered=retry_outcome == "ok" and code == 200 and outcome != "error",
                   duration_ms=(time.monotonic_ns() - self.started) // 1_000_000, **timings))


class _ClaimStore:
    def __init__(self, store, collection):
        self.store = store
        self.collection = collection
        self.reservation = None

    def read(self, key):
        with self.collection.measure("anchor"):
            return self.store.read(key)

    def reserve_evaluation(self, key):
        # The SDK advances next_poll on every poll. Match the entire saved
        # record so a slow GET cannot take over a newer poll's reservation.
        def extend(current):
            require(self.reservation is not None and current.get("id") == self.reservation["id"])
            if current.get("next_poll") != self.reservation["next_poll"]:
                raise SlowDown()
            now = time.time()
            require(current == self.reservation and now < current["expires"])
            # Leave a second for the write acknowledgement. Neither a slow
            # commit nor the extended reservation can move the actual expiry.
            until = max(current["next_poll"], math.ceil(now + poll.ATTEMPT) + 1)
            return dict(current, next_poll=min(current["expires"], until))

        with self.collection.measure("reserve"):
            self.reservation = self.store.update(key, extend, {})
            self.collection.reserved_until = self.reservation["next_poll"]

    def update(self, key, change, initial):
        reserve = self.collection.deadline is None

        def transition(current):
            if not reserve:
                require(current == self.reservation)
            return change(current)

        with self.collection.measure("reserve" if reserve else "consume"):
            # Only a bound terminal replay returns the unchanged snapshot. Both
            # next_poll and consumption still require a confirmed atomic write.
            item = self.store.update(key, transition, initial, skip_unchanged=reserve)
            if "status" not in item:
                # The SDK returns no expiry for pending. Check the local deadline
                # again at release, after the round trip and final quota charge.
                self.reservation = item
                self.collection.deadline = item["expires"]
            elif item["status"] not in ("denied", "expired", "consumed"):
                raise Unavailable()
            elif not reserve:
                self.collection.stage = "release"
            return item


class _StatusClient(Client):
    def claim(self, caller, request_id, *, operation, purpose):
        try:
            return super().claim(caller, request_id, operation=operation, purpose=purpose)
        finally:
            poll.release(self.trust.store.collection)

    def _call(self, path, body=None, *, key=None):
        # The SDK still constructs the evaluation and verifies its proof.
        collection = self.trust.store.collection
        posting = body is not None
        expires = collection.deadline
        require(key is None and expires is not None and time.time() < expires)
        if posting:
            require(path == EVALUATE)
            self.trust.store.reserve_evaluation(self.key)
            expires = collection.reserved_until
            require(time.time() < expires)
            collection.kit_http_status = None
        with collection.measure("reevaluate" if posting else "poll"):
            budget = poll.ATTEMPT if posting else poll.BUDGET
            end = time.monotonic() + min(budget, expires - time.time())
            token = self.token(end) if callable(self.token) else self.token
            try:
                if posting:
                    reply = poll.reevaluate(self.base, token, body, end, collection)
                else:
                    reply = poll.read(self.base, path, token, end, collection)
            except HTTPError as exc:
                if posting and exc.code in (500, 502, 503, 504):
                    raise ReevaluationUnavailable() from None
                if exc.code == 429:
                    raise SlowDown() from None
                if exc.code == 409:
                    raise Busy() from None
                raise Unavailable() from None
            except (OSError, HTTPException, ValueError) as exc:
                cause = exc.reason if not posting and isinstance(exc, URLError) else exc
                if isinstance(cause, (TimeoutError, ConnectionError, IncompleteRead, SSLEOFError, SSLZeroReturnError)):
                    if posting:
                        raise ReevaluationUnavailable() from None
                    raise PollUnavailable() from None
                if not posting and (isinstance(cause, socket.gaierror)
                                    or isinstance(cause, OSError) and cause.errno in UNREACHABLE):
                    raise PollUnavailable() from None
                raise Unavailable() from None
        collection.kit_http_status = 200
        collection.stage = "verify" if posting else "check"
        return reply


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


def local_secret(env_setting, file_setting, *, create=False):
    has_env = bool(os.getenv(env_setting))
    has_file = bool(os.getenv(file_setting))
    if has_env and has_file:
        raise NotConfigured("Configure only one approval token source")
    if has_env:
        token = os.environ[env_setting].rstrip("\r\n")
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
            raise NotConfigured("Invalid approval token")
        return token
    if has_file:
        return local_token(file_setting, create=create)
    raise NotConfigured("Missing approval token")


def trust(*, azure, collection=None):
    origin = os.environ["MAIL_APPROVAL_ORIGIN"]
    if azure:
        if not origin.startswith("https://"):
            raise NotConfigured("HTTPS approval origin required")
        store = BlobStore(os.environ["MAIL_APPROVAL_TRUST_BLOB_URL"])
    else:
        store = SQLiteStore(os.environ["MAIL_APPROVAL_TRUST_DB"])
    if collection:
        store = _ClaimStore(store, collection)
    return Trust(store, origin=origin, audience=os.environ["MAIL_APPROVAL_AUDIENCE"],
                 app_id=os.environ["MAIL_APPROVAL_APP_ID"], owner=os.environ["MAIL_APPROVAL_OWNER"],
                 client_id=os.environ["MAIL_APPROVAL_GOOGLE_CLIENT_ID"], email=os.environ["MAIL_APPROVAL_OWNER_EMAIL"])


def client(*, azure, collection=None):
    try:
        anchors = trust(azure=azure, collection=collection)
        if azure:
            resource = os.environ["MAIL_APPROVAL_API_RESOURCE"]
            if not re.fullmatch(RESOURCE, resource):
                raise NotConfigured("Invalid approval API resource")

            def token(end=None):
                with collection.measure("identity") if collection else nullcontext():
                    if end is not None:
                        return poll.before(end, managed_identity_token, resource)
                    return managed_identity_token(resource)

            base_url = None
        else:
            token = local_secret("MAIL_APPROVAL_API_TOKEN", "MAIL_APPROVAL_API_TOKEN_FILE")
            base_url = os.getenv("MAIL_APPROVAL_BASE_URL")
        factory = _StatusClient if collection else Client
        return factory(anchors, token=token, base_url=base_url, resource_type="mailbox",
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
    _emit(event)


def enrollment_response(raw, *, azure, diagnostic_id=None):
    started = time.monotonic_ns()
    stage, outcome, status, result = _enroll(raw, azure=azure)
    log_enrollment(started, diagnostic_id, status, stage=stage, outcome=outcome)
    return status, result
