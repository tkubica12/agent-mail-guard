"""Unified standalone WSGI host for Azure Container Apps Express and local Docker deployments."""

import hashlib
import hmac
import json
import logging
import os
import time
from http import HTTPStatus
from pathlib import Path

from guard.approval import enrollment_response, local_secret, log_enrollment
from guard.entra import AuthError, EntraAuthenticator
from guard.http import MAX_REQUEST, ROUTES, dispatch


def resolve_mode() -> str:
    mode = os.getenv("MAIL_GUARD_MODE")
    if mode is None:
        return "azure" if os.getenv("WEBSITE_HOSTNAME") else "local"
    normalized = mode.strip().lower()
    if normalized not in ("azure", "local"):
        raise ValueError("MAIL_GUARD_MODE must be 'azure' or 'local'")
    return normalized


def _load_local_bearer_token() -> bytes:
    has_env = "MAIL_TOKEN" in os.environ
    has_file = "MAIL_TOKEN_FILE" in os.environ
    if has_env and has_file:
        raise ValueError("Configure either MAIL_TOKEN or MAIL_TOKEN_FILE, not both")
    if has_file:
        return Path(os.environ["MAIL_TOKEN_FILE"]).read_bytes().strip()
    if has_env:
        return os.environ["MAIL_TOKEN"].strip().encode("utf-8")
    raise ValueError("MAIL_TOKEN or MAIL_TOKEN_FILE is required in local mode")


def _wrap_wsgi(handle):
    def serve(env, start_response):
        status, result = handle(env)
        start_response(f"{status} {HTTPStatus(status).phrase}",
                       [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(result).encode()]

    return serve


def _healthz(env):
    if env["REQUEST_METHOD"] != "GET":
        return 405, {"error": "Use GET."}
    return 200, {"status": "ok"}


def _read_json_request(env, reject):
    if env["REQUEST_METHOD"] != "POST":
        return reject(405, "Use POST."), None
    if env.get("CONTENT_TYPE", "").partition(";")[0].lower() != "application/json":
        return reject(415, "JSON required."), None
    size = env.get("CONTENT_LENGTH", "")
    if not size.isdecimal() or len(size) > 6 or int(size) > MAX_REQUEST:
        return reject(413, "Invalid request size."), None
    return None, env["wsgi.input"].read(int(size))


def application(token: bytes):
    """Build a local-mode WSGI application authenticated by a static ASCII bearer token."""
    if len(token) < 32 or not token.isascii() or any(b < 33 or b > 126 for b in token):
        raise ValueError("A random ASCII bearer token of at least 32 characters is required")
    local_id = hashlib.sha256(token).hexdigest()
    site = None
    if os.getenv("MAIL_APPROVAL_SITE_TOKEN") or os.getenv("MAIL_APPROVAL_SITE_TOKEN_FILE"):
        site = local_secret("MAIL_APPROVAL_SITE_TOKEN", "MAIL_APPROVAL_SITE_TOKEN_FILE", create=True).encode("ascii")
        if hmac.compare_digest(site, token):
            raise ValueError("Separate site token required")
    if os.getenv("MAIL_APPROVAL_API_TOKEN") or os.getenv("MAIL_APPROVAL_API_TOKEN_FILE"):
        backend = local_secret("MAIL_APPROVAL_API_TOKEN", "MAIL_APPROVAL_API_TOKEN_FILE").encode("ascii")
        if hmac.compare_digest(backend, token) or site and hmac.compare_digest(backend, site):
            raise ValueError("Separate approval API token required")

    def handle(env):
        path = env["PATH_INFO"]
        if path == "/healthz":
            return _healthz(env)
        auth = env.get("HTTP_AUTHORIZATION", "").encode("utf-8")
        enrollment = path == "/api/owner_enrollment"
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
        if not enrollment and path not in {"/api/" + route for route in ROUTES}:
            return 404, {"error": "Unknown operation."}
        error, body = _read_json_request(env, reject)
        if error is not None:
            return error
        if enrollment:
            return enrollment_response(body, azure=False, diagnostic_id=diagnostic_id)
        return dispatch(path[5:], body, local_id=local_id)

    return _wrap_wsgi(handle)


def azure_application(authenticator: EntraAuthenticator | None = None):
    """Build an Azure-mode WSGI application authenticated in-app via Entra ID v2 app-only JWTs."""
    verifier = authenticator or EntraAuthenticator.from_env()

    def handle(env):
        path = env["PATH_INFO"]
        if path == "/healthz":
            return _healthz(env)
        enrollment = path == "/api/owner_enrollment"
        try:
            caller = verifier.authenticate(env.get("HTTP_AUTHORIZATION"), enrollment=enrollment)
        except AuthError as exc:
            return exc.status_code, {"error": exc.message}

        started = time.monotonic_ns() if enrollment else 0
        diagnostic_id = env.get("HTTP_X_APPROVAL_DIAGNOSTIC_ID") if enrollment else None

        def reject(status, message):
            if enrollment:
                log_enrollment(started, diagnostic_id, status)
            return status, {"error": message}

        if env["REQUEST_METHOD"] != "POST":
            return reject(405, "Use POST.")
        if not enrollment and path not in {"/api/" + route for route in ROUTES}:
            return 404, {"error": "Unknown operation."}
        error, body = _read_json_request(env, reject)
        if error is not None:
            return error
        if enrollment:
            return enrollment_response(body, azure=True, diagnostic_id=diagnostic_id)
        return dispatch(path[5:], body, caller=caller)

    return _wrap_wsgi(handle)


def create_app():
    mode = resolve_mode()
    if mode == "azure":
        return azure_application()
    return application(_load_local_bearer_token())


if __name__ == "__main__":
    from waitress import serve

    # Waitress prefixes root log messages. Keep approval events as raw JSON.
    approval_log = logging.getLogger("guard.approval")
    approval_log.addHandler(logging.StreamHandler())
    approval_log.propagate = False

    mode = resolve_mode()
    for key in ("IMAP_USER", "IMAP_PASSWORD"):
        if key not in os.environ and key + "_FILE" in os.environ:
            os.environ[key] = Path(os.environ[key + "_FILE"]).read_text(encoding="utf-8").rstrip("\r\n")
    app = azure_application() if mode == "azure" else application(_load_local_bearer_token())
    host = os.getenv("MAIL_BIND", "0.0.0.0" if mode == "azure" else "127.0.0.1")
    port = int(os.getenv("MAIL_PORT") or os.getenv("PORT") or "8080")
    threads = int(os.getenv("MAIL_THREADS", "8"))
    serve(app, host=host, port=port, threads=threads,
          max_request_body_size=MAX_REQUEST, expose_tracebacks=False, log_socket_errors=False)
