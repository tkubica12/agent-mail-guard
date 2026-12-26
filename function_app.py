"""Azure only: mandatory App Service authentication, no direct worker access."""

import json
import os

import azure.functions as func

from guard.approval import enrollment_response
from guard.http import dispatch

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


def _run(req: func.HttpRequest, operation: str) -> func.HttpResponse:
    principals = {v.strip().lower() for v in os.getenv("ALLOWED_CALLER_OBJECT_IDS", "").split(",") if v.strip()}
    caller = req.headers.get("x-ms-client-principal-id", "").lower()
    provider = req.headers.get("x-ms-client-principal-idp", "").lower()
    site = os.getenv("MAIL_APPROVAL_SITE_OBJECT_ID", "").strip().lower()
    enrollment = operation == "owner_enrollment"
    allowed = caller == site and caller not in principals if enrollment else caller in principals and caller != site
    if not os.getenv("WEBSITE_HOSTNAME") or provider != "aad" or not caller or not allowed:
        status, result = 403, {"error": "Caller not allowed."}
    elif enrollment:
        status, result = enrollment_response(req.get_body(), azure=True,
                                             diagnostic_id=req.headers.get("X-Approval-Diagnostic-Id"))
    elif operation == "approval_test_status" and req.method != "POST":
        status, result = 405, {"error": "Use POST."}
    else:
        status, result = dispatch(operation, req.get_body(), caller=caller,
                                  has_query=bool(req.params or req.url.partition("?")[2]))
    return func.HttpResponse(json.dumps(result), status_code=status, mimetype="application/json",
                             headers={"Cache-Control": "no-store"})


@app.route(route="owner_enrollment", methods=["POST"])
def owner_enrollment(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "owner_enrollment")


@app.route(route="prepare_approval_test", methods=["POST"])
def prepare_approval_test(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "prepare_approval_test")


@app.route(route="approval_test_status", methods=["POST"])
def approval_test_status(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "approval_test_status")


@app.route(route="search", methods=["POST"])
def search(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "search")


@app.route(route="sync", methods=["POST"])
def sync(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "sync")


@app.route(route="read", methods=["POST"])
def read(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "read")


@app.route(route="attachments", methods=["POST"])
def attachments(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "attachments")


@app.route(route="attachment_preview", methods=["POST"])
def attachment_preview(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "attachment_preview")


@app.route(route="attachment_previews", methods=["POST"])
def attachment_previews(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "attachment_previews")


@app.route(route="prepare_attachment", methods=["POST"])
def prepare_attachment(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "prepare_attachment")


@app.route(route="attachment_status", methods=["POST"])
def attachment_status(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "attachment_status")


@app.route(route="policy", methods=["POST"])
def policy(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "policy")


@app.route(route="prepare_exception", methods=["POST"])
def prepare_exception(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "prepare_exception")


@app.route(route="exception_status", methods=["POST"])
def exception_status(req: func.HttpRequest) -> func.HttpResponse:
    return _run(req, "exception_status")
