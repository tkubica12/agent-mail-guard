"""Google OpenID Connect authorization code flow with PKCE. Identity only: openid and email."""

import hashlib
import hmac
import json
import secrets
import time
from base64 import urlsafe_b64encode
from urllib.parse import urlencode
from urllib.request import Request

from guard.azure import open_request
from guard.enrollment import google_claims

RETRY = {"interaction_required", "login_required", "consent_required", "account_selection_required"}


class Google:
    def __init__(self, origin, client_id, secret, email):
        if not secret.strip():
            raise ValueError("Missing owner configuration")
        self.client = client_id
        self.secret = secret
        self.email = email
        self.redirect = origin + "/callback"

    def start(self, nonce=None, *, purpose="login", silent=False):
        verifier = secrets.token_urlsafe(48)
        flow = dict(verifier=verifier, state=secrets.token_urlsafe(), nonce=nonce or secrets.token_urlsafe(),
                    purpose=purpose, silent=silent, expires=time.time() + 300)
        challenge = urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = dict(response_type="code", scope="openid email", client_id=self.client, redirect_uri=self.redirect,
                      state=flow["state"], nonce=flow["nonce"], code_challenge=challenge, code_challenge_method="S256")
        if purpose == "enroll":
            params["login_hint"] = self.email
        if silent:
            params["prompt"] = "none"
        return flow, "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)

    def verify(self, flow, state, code, *, sub=None):
        """ID token and claims of the allowlisted owner for this flow, or None."""
        if (not flow or not code or time.time() >= flow["expires"]
                or not hmac.compare_digest(flow["state"].encode(), state.encode())):
            return None
        form = dict(grant_type="authorization_code", client_id=self.client, client_secret=self.secret,
                    code=code, code_verifier=flow["verifier"], redirect_uri=self.redirect)
        with open_request(Request("https://oauth2.googleapis.com/token", data=urlencode(form).encode()), timeout=10) as r:
            token = json.load(r)["id_token"]
        claims = google_claims(token, client=self.client, email=self.email, expected_nonce=flow["nonce"], sub=sub)
        return (token, claims) if claims else None
