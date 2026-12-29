"""Managed identity (system- or user-assigned) and Key Vault on Azure public cloud."""

import json
import os
import re
import threading
import time
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

GUID_RE = re.compile(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def open_request(request: Request, timeout: int = 30):
    return build_opener(ProxyHandler({}), _NoRedirect()).open(request, timeout=timeout)


_token_lock = threading.Lock()
_tokens: dict[tuple[str, str], tuple[str, float]] = {}


def clear_token_cache() -> None:
    with _token_lock:
        _tokens.clear()


def managed_identity_token(resource: str, *, client_id: str | None = None) -> str:
    effective_client_id = (client_id if client_id is not None else os.getenv("AZURE_CLIENT_ID", "")).strip()
    if effective_client_id:
        if not GUID_RE.fullmatch(effective_client_id):
            raise ValueError("Invalid AZURE_CLIENT_ID")
        effective_client_id = effective_client_id.lower()
    cache_key = (resource, effective_client_id)
    with _token_lock:
        cached = _tokens.get(cache_key)
        if cached and cached[1] > time.time() + 300:
            return cached[0]
    params = {"resource": resource, "api-version": "2019-08-01"}
    if effective_client_id:
        params["client_id"] = effective_client_id
    req = Request(os.environ["IDENTITY_ENDPOINT"] + "?" + urlencode(params),
                  headers={"X-IDENTITY-HEADER": os.environ["IDENTITY_HEADER"]})
    with open_request(req) as response:
        if getattr(response, "status", 200) != 200:
            raise RuntimeError("Managed identity token request failed")
        data = json.load(response)
    token = data.get("access_token")
    expires_on = data.get("expires_on")
    if not isinstance(token, str) or not token or expires_on is None:
        raise RuntimeError("Malformed managed identity token response")
    expiry = float(expires_on)
    with _token_lock:
        _tokens[cache_key] = token, expiry
    return token


def key_vault_secret(vault: str, name: str) -> str:
    if not re.fullmatch(r"https://[a-zA-Z0-9-]+\.vault\.azure\.net/?", vault) or not re.fullmatch(r"[\w-]+", name):
        raise ValueError("Invalid vault configuration")
    url = f"{vault.rstrip('/')}/secrets/{name}?api-version=7.4"
    token = managed_identity_token("https://vault.azure.net")
    with open_request(Request(url, headers={"Authorization": "Bearer " + token})) as response:
        if getattr(response, "status", 200) != 200:
            raise RuntimeError("Key Vault secret request failed")
        value = json.load(response).get("value")
    if not isinstance(value, str) or not value:
        raise RuntimeError("Empty Key Vault secret value")
    return value
