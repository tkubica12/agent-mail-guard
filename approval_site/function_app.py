"""Entry point packaged only in the separate owner Function App."""

import azure.functions as func

from approval_site import create_app

app = func.WsgiFunctionApp(app=create_app().wsgi_app, http_auth_level=func.AuthLevel.ANONYMOUS)
