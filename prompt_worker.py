"""Optional offline Horizon Labs worker, run separately from the guard."""

import hmac
import json
import os
from pathlib import Path

from guard.horizon import load_classifier


def application(token: bytes, classify):
    if len(token) < 32 or not token.isascii():
        raise ValueError("Invalid worker token")

    def serve(env, start_response):
        status, body = "403 Forbidden", {}
        if (env["REQUEST_METHOD"] == "POST" and env["PATH_INFO"] == "/classify"
                and hmac.compare_digest(env.get("HTTP_AUTHORIZATION", "").encode(), b"Bearer " + token)):
            try:
                size = int(env["CONTENT_LENGTH"])
                if not 0 < size <= 65536:
                    raise ValueError()
                text = json.loads(env["wsgi.input"].read(size))["document"]
                if not isinstance(text, str) or not 0 < len(text) <= 4800:
                    raise ValueError()
                body = {"attackDetected": classify(text)}
                status = "200 OK"
            except Exception:
                status = "503 Service Unavailable"
        start_response(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(body).encode()]
    return serve


if __name__ == "__main__":
    from waitress import serve

    token = Path(os.environ["MAIL_PROMPT_TOKEN_FILE"]).read_bytes().strip()
    classifier = load_classifier(Path(os.environ["MAIL_PROMPT_MODEL"]))
    serve(application(token, classifier), host="127.0.0.1", port=int(os.getenv("MAIL_PROMPT_PORT", "8091")),
          threads=1, max_request_body_size=65536, expose_tracebacks=False, log_socket_errors=False)
