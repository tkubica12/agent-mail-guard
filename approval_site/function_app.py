"""Entry point packaged only in the separate owner Function App."""

import logging
from io import BytesIO, StringIO
from urllib.parse import unquote_to_bytes, urlsplit
from wsgiref.headers import Headers

import azure.functions as func

from approval_site import create_app


def unavailable(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse("Owner site not configured. / Stránka vlastníka není nastavena.", status_code=503,
                             mimetype="text/plain", charset="utf-8", headers={"Cache-Control": "no-store"})


def latin1(value):
    return value.encode().decode("latin-1")


def bridge(site, req: func.HttpRequest) -> func.HttpResponse:
    """Run the WSGI site and return its response unchanged, including 5xx status and body."""
    url = urlsplit(req.url)
    body = req.get_body() or b""
    environ = {
        "REQUEST_METHOD": req.method, "SCRIPT_NAME": "", "PATH_INFO": unquote_to_bytes(url.path).decode("latin-1"),
        "QUERY_STRING": latin1(url.query), "SERVER_NAME": url.hostname or "", "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_PORT": str(url.port or (443 if url.scheme == "https" else 80)), "CONTENT_LENGTH": str(len(body)),
        "wsgi.version": (1, 0), "wsgi.url_scheme": url.scheme, "wsgi.input": BytesIO(body),
        "wsgi.errors": StringIO(), "wsgi.multithread": False, "wsgi.multiprocess": False, "wsgi.run_once": False,
    }
    for name, value in req.headers.items():
        key = name.upper().replace("-", "_")
        if key != "CONTENT_LENGTH":
            environ[key if key == "CONTENT_TYPE" else "HTTP_" + key] = latin1(value)
    started = []

    def start_response(status, headers, exc_info=None):
        started[:] = [int(status.split(" ", 1)[0]), Headers(headers)]

    result = site(environ, start_response)
    try:
        content = b"".join(result)
    finally:
        if hasattr(result, "close"):
            result.close()
    status, headers = started
    return func.HttpResponse(content, status_code=status, headers=headers, mimetype=headers.get("Content-Type"))


try:
    site = create_app().wsgi_app
except (KeyError, ValueError):
    logging.error("Owner site configuration incomplete")
    site = None

# Every path matches this function, so the platform never serves its default page.
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


@app.function_name(name="http_app_func")
@app.route(route="/{*route}")
def http_app_func(req: func.HttpRequest) -> func.HttpResponse:
    return bridge(site, req) if site else unavailable(req)
