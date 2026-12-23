"""Entry point packaged only in the separate owner Function App."""

import logging

import azure.functions as func

from approval_site import create_app


def unavailable(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse("Owner site not configured. / Stránka vlastníka není nastavena.", status_code=503,
                             mimetype="text/plain", charset="utf-8", headers={"Cache-Control": "no-store"})


try:
    app = func.WsgiFunctionApp(app=create_app().wsgi_app, http_auth_level=func.AuthLevel.ANONYMOUS)
except (KeyError, ValueError):
    logging.error("Owner site configuration incomplete")
    # Every path still matches a function, so the platform never serves its default page.
    app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)
    app.route(route="/{*route}")(unavailable)
