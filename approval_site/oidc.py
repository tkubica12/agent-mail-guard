"""Google OpenID Connect authorization code flow, no offline or mail scopes."""

import hashlib
import hmac
import json
import secrets
import time
from base64 import urlsafe_b64encode
from urllib.parse import urlencode
from urllib.request import Request

import jwt

from guard.azure import open_request


class Google:
    def __init__(self, origin, client_id, secret, subject):
        if not all(value.strip() for value in (client_id, secret, subject)):
            raise ValueError("Missing owner configuration")
        self.client = client_id
        self.secret = secret
        self.subject = subject
        self.redirect = origin + "/callback"
        self.keys = jwt.PyJWKClient("https://www.googleapis.com/oauth2/v3/certs", timeout=10)

    def start(self):
        verifier = secrets.token_urlsafe(48)
        flow = dict(verifier=verifier, state=secrets.token_urlsafe(), nonce=secrets.token_urlsafe(),
                    expires=time.time() + 300)
        challenge = urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = dict(response_type="code", scope="openid", client_id=self.client, redirect_uri=self.redirect,
                      state=flow["state"], nonce=flow["nonce"], code_challenge=challenge, code_challenge_method="S256")
        return flow, "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)

    def verify(self, flow, state, code):
        if (not flow or not code or time.time() >= flow["expires"]
                or not hmac.compare_digest(flow["state"].encode(), state.encode())):
            return False
        form = dict(grant_type="authorization_code", client_id=self.client, client_secret=self.secret,
                    code=code, code_verifier=flow["verifier"], redirect_uri=self.redirect)
        with open_request(Request("https://oauth2.googleapis.com/token", data=urlencode(form).encode()), timeout=10) as r:
            token = json.load(r)["id_token"]
        key = self.keys.get_signing_key_from_jwt(token)
        try:
            claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=self.client,
                                issuer=["https://accounts.google.com", "accounts.google.com"],
                                options={"strict_aud": True, "require": ["exp", "iat", "sub", "nonce", "iss", "aud"]})
        except jwt.InvalidTokenError:
            return False
        return (claims.get("azp", self.client) == self.client and claims["sub"] == self.subject
                and claims["nonce"] == flow["nonce"])
