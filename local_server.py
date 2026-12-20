"""Standalone WSGI host. Easy Auth headers have no meaning here."""

import hashlib
import hmac
import json
import os
from http import HTTPStatus
from pathlib import Path

from guard.http import MAX_REQUEST, ROUTES, dispatch


def application(token: bytes):
    if len(token) < 32 or not token.isascii() or any(b < 33 or b > 126 for b in token):
        raise ValueError("A random ASCII bearer token of at least 32 characters is required")
    local_id = hashlib.sha256(token).hexdigest()

    def handle(env):
        auth = env.get("HTTP_AUTHORIZATION", "").encode("utf-8")
        if not hmac.compare_digest(auth, b"Bearer " + token):
            return 401, {"error": "Authentication required."}
        if env["REQUEST_METHOD"] != "POST":
            return 405, {"error": "Use POST."}
        path = env["PATH_INFO"]
        if path not in {"/api/" + route for route in ROUTES}:
            return 404, {"error": "Unknown operation."}
        if env.get("CONTENT_TYPE", "").partition(";")[0].lower() != "application/json":
            return 415, {"error": "JSON required."}
        size = env.get("CONTENT_LENGTH", "")
        if not size.isdecimal() or len(size) > 6 or int(size) > MAX_REQUEST:
            return 413, {"error": "Invalid request size."}
        return dispatch(path[5:], env["wsgi.input"].read(int(size)), local_id=local_id)

    def serve(env, start_response):
        status, result = handle(env)
        start_response(f"{status} {HTTPStatus(status).phrase}",
                       [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(result).encode()]

    return serve


if __name__ == "__main__":
    from waitress import serve

    token = Path(os.environ["MAIL_TOKEN_FILE"]).read_bytes().strip()
    for key in ("IMAP_USER", "IMAP_PASSWORD"):
        if key + "_FILE" in os.environ:
            os.environ[key] = Path(os.environ[key + "_FILE"]).read_text(encoding="utf-8").rstrip("\r\n")
    serve(application(token), host=os.getenv("MAIL_BIND", "127.0.0.1"), port=8080,
          max_request_body_size=MAX_REQUEST, expose_tracebacks=False, log_socket_errors=False)
