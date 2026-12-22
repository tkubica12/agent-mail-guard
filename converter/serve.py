"""Disposable reader launcher and optional loopback broker. Never import parsers here."""

import hmac
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_INPUT = 8 * 1024 * 1024
MAX_OUTPUT = 1024 * 1024


def isolated(data, kind, member, packages):
    if sys.platform != "linux" or os.geteuid() == 0 or sys.version_info[:2] != (3, 12):
        raise RuntimeError("Use a non-root Linux host with Python 3.12")
    if not 0 < len(data) <= MAX_INPUT or kind not in ("csv", "xlsx", "docx", "pdf", "zip") or not -1 <= member < 32:
        raise ValueError("Invalid conversion request")
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryFile(dir="/dev/shm") as output:
        process = subprocess.run([
            "/usr/bin/unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--ipc",
            "--fork", "--kill-child", "/bin/sh", str(here / "isolate.sh"), root, str(here),
            str(packages), sys.base_prefix, kind, str(member),
        ], input=data, stdout=output, stderr=subprocess.DEVNULL, timeout=12,
            env={"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, cwd="/")
        output.seek(0)
        result = output.read(MAX_OUTPUT + 1)
        if process.returncode or not 0 < len(result) <= MAX_OUTPUT:
            raise RuntimeError("No complete conversion")
        return result


def application(token, packages):
    if len(token) < 32 or not token.isascii() or any(b < 33 or b > 126 for b in token):
        raise ValueError("A separate random broker credential is required")

    def serve(env, respond):
        if not hmac.compare_digest(env.get("HTTP_AUTHORIZATION", "").encode(), b"Bearer " + token):
            respond("401 Unauthorized", [])
            return []
        size = env.get("CONTENT_LENGTH", "")
        kind = env.get("HTTP_X_DOCUMENT_FORMAT")
        member = env.get("HTTP_X_MEMBER_INDEX", "-1")
        if (env["REQUEST_METHOD"] != "POST" or env["PATH_INFO"] != "/convert"
                or env.get("CONTENT_TYPE") != "application/octet-stream"
                or kind not in ("csv", "xlsx", "docx", "pdf", "zip")
                or member not in {str(i) for i in range(-1, 32)}
                or not size.isdecimal() or len(size) > 8 or not 0 < int(size) <= MAX_INPUT):
            respond("400 Bad Request", [])
            return []
        data = env["wsgi.input"].read(int(size))
        try:
            if len(data) != int(size):
                raise ValueError()
            result = isolated(data, kind, int(member), packages)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
            respond("503 Service Unavailable", [])
            return []
        respond("200 OK", [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [result]
    return serve


if __name__ == "__main__":
    from waitress import serve

    credential = Path(os.environ["CONVERTER_TOKEN_FILE"]).read_bytes().strip()
    libraries = Path(os.environ["CONVERTER_PACKAGES"]).resolve(strict=True)
    serve(application(credential, libraries), host="127.0.0.1", port=8093, threads=2,
          max_request_body_size=MAX_INPUT, inbuf_overflow=MAX_INPUT + 1, outbuf_overflow=MAX_OUTPUT + 1,
          expose_tracebacks=False, log_socket_errors=False)
