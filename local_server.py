"""Standalone WSGI host. Easy Auth headers have no meaning here."""

import hashlib
import hmac
import json
import logging
import os
import time
from http import HTTPStatus
from pathlib import Path

from guard.approval import enrollment_response, local_token, log_enrollment
from guard.http import MAX_REQUEST, ROUTES, dispatch


def validate_token(token: bytes):
    if len(token) < 32 or not token.isascii() or any(b < 33 or b > 126 for b in token):
        raise ValueError("A random ASCII bearer token of at least 32 characters is required")


def load_imap_files():
    for key in ("IMAP_USER", "IMAP_PASSWORD"):
        if key + "_FILE" in os.environ:
            os.environ[key] = Path(os.environ[key + "_FILE"]).read_text(encoding="utf-8").rstrip("\r\n")


def application(token: bytes):
    validate_token(token)
    local_id = hashlib.sha256(token).hexdigest()
    site = None
    if os.getenv("MAIL_APPROVAL_SITE_TOKEN_FILE"):
        site = local_token("MAIL_APPROVAL_SITE_TOKEN_FILE", create=True).encode("ascii")
        if hmac.compare_digest(site, token):
            raise ValueError("Separate site token required")
    if os.getenv("MAIL_APPROVAL_API_TOKEN_FILE"):
        backend = local_token("MAIL_APPROVAL_API_TOKEN_FILE").encode("ascii")
        if hmac.compare_digest(backend, token) or site and hmac.compare_digest(backend, site):
            raise ValueError("Separate approval API token required")

    def handle(env):
        auth = env.get("HTTP_AUTHORIZATION", "").encode("utf-8")
        enrollment = env["PATH_INFO"] == "/api/owner_enrollment"
        if enrollment:
            if (not site or env.get("REMOTE_ADDR") != "127.0.0.1" or "HTTP_ORIGIN" in env
                    or not hmac.compare_digest(auth, b"Bearer " + site)):
                return 403, {"error": "Caller not allowed."}
            started = time.monotonic_ns()
            diagnostic_id = env.get("HTTP_X_APPROVAL_DIAGNOSTIC_ID")
        elif not hmac.compare_digest(auth, b"Bearer " + token):
            return 401, {"error": "Authentication required."}

        def reject(status, message):
            if enrollment:
                log_enrollment(started, diagnostic_id, status)
            return status, {"error": message}

        if env["REQUEST_METHOD"] != "POST":
            return reject(405, "Use POST.")
        path = env["PATH_INFO"]
        if not enrollment and path not in {"/api/" + route for route in ROUTES}:
            return 404, {"error": "Unknown operation."}
        if env.get("CONTENT_TYPE", "").partition(";")[0].lower() != "application/json":
            return reject(415, "JSON required.")
        size = env.get("CONTENT_LENGTH", "")
        if not size.isdecimal() or len(size) > 6 or int(size) > MAX_REQUEST:
            return reject(413, "Invalid request size.")
        if enrollment:
            return enrollment_response(env["wsgi.input"].read(int(size)), azure=False, diagnostic_id=diagnostic_id)
        return dispatch(path[5:], env["wsgi.input"].read(int(size)), local_id=local_id)

    def serve(env, start_response):
        status, result = handle(env)
        start_response(f"{status} {HTTPStatus(status).phrase}",
                       [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(result).encode()]

    return serve


if __name__ == "__main__":
    from waitress import serve

    # Waitress prefixes root log messages. Keep approval events as raw JSON.
    approval_log = logging.getLogger("guard.approval")
    approval_log.addHandler(logging.StreamHandler())
    approval_log.propagate = False
    token = Path(os.environ["MAIL_TOKEN_FILE"]).read_bytes().strip()
    load_imap_files()
    serve(application(token), host=os.getenv("MAIL_BIND", "127.0.0.1"), port=int(os.getenv("MAIL_PORT", "8080")),
          max_request_body_size=MAX_REQUEST, expose_tracebacks=False, log_socket_errors=False)
