"""System-assigned App Service identity and Key Vault on Azure public cloud."""

import json
import os
import re
import time
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def open_request(request: Request, timeout: int = 30):
    return build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=timeout)


_tokens: dict[str, tuple[str, float]] = {}


def managed_identity_token(resource: str) -> str:
    cached = _tokens.get(resource)
    if cached and cached[1] > time.time() + 300:
        return cached[0]
    query = urlencode({"resource": resource, "api-version": "2019-08-01"})
    req = Request(os.environ["IDENTITY_ENDPOINT"] + "?" + query,
                  headers={"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]})
    with open_request(req) as response:
        data = json.load(response)
    token = data["access_token"]
    _tokens[resource] = token, float(data["expires_on"])
    return token


def key_vault_secret(vault: str, name: str) -> str:
    if not re.fullmatch(r"https://[a-zA-Z0-9-]+\.vault\.azure\.net/?", vault) or not re.fullmatch(r"[\w-]+", name):
        raise ValueError("Invalid vault configuration")
    url = f"{vault.rstrip('/')}/secrets/{name}?api-version=7.4"
    token = managed_identity_token("https://vault.azure.net")
    with open_request(Request(url, headers={"Authorization": "Bearer " + token})) as response:
        return json.load(response)["value"]
