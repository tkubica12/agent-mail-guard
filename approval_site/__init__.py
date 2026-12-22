"""Owner-only WSGI application. Do not mount it inside the agent API."""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from datetime import date, timedelta
from urllib.parse import urlsplit

from flask import Flask, abort, redirect, render_template, request, session
from webauthn import (
    generate_authentication_options, generate_registration_options, options_to_json,
    verify_authentication_response, verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, UserVerificationRequirement,
)
from werkzeug.exceptions import HTTPException

from guard.approval import Approvals, Unavailable, digest, issuer_key, passkey, timestamp
from .oidc import Google

UV = UserVerificationRequirement.REQUIRED


def create_app():
    bootstrap = os.getenv("APPROVAL_BOOTSTRAP_SHA256")
    approvals = Approvals.configured(azure=bool(os.getenv("MAIL_APPROVAL_BLOB_URL")),
                                     issuer=None if bootstrap else issuer_key(private=False))
    origin = approvals.origin
    rp = urlsplit(origin).hostname
    google = Google(origin, os.environ["GOOGLE_CLIENT_ID"], os.environ["GOOGLE_CLIENT_SECRET"],
                    os.environ["GOOGLE_OWNER_SUB"])
    secret = os.environ["APPROVAL_SESSION_KEY"]
    cred = os.getenv("APPROVAL_CREDENTIAL_ID")
    public = os.getenv("APPROVAL_PUBLIC_KEY")
    if len(secret) < 32 or (bootstrap and (cred or public or not re.fullmatch("[0-9a-f]{64}", bootstrap))):
        raise ValueError("Invalid session or enrollment configuration")
    if not bootstrap:
        if not cred or not public:
            raise ValueError("Configure a pinned passkey or an isolated enrollment")
        key_id, public_key = passkey(cred, public)
    identity = digest([origin, approvals.mailbox, google.subject, google.client, cred, public, bootstrap])
    app = Flask(__name__, static_folder=None)
    app.config.update(SECRET_KEY=secret, SESSION_COOKIE_NAME="__Host-approval", SESSION_COOKIE_SECURE=True,
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_REFRESH_EACH_REQUEST=False,
                      PERMANENT_SESSION_LIFETIME=timedelta(minutes=10), MAX_CONTENT_LENGTH=65536)

    def owner():
        return session.get("owner") == identity and session.get("until", 0) > time.time()

    def page(view, **kwargs):
        lang = session.get("lang", "cs")
        return render_template("page.html", lang=lang, t=lambda cs, en: cs if lang == "cs" else en,
                               view=view, signed_in=owner(), **kwargs)

    @app.before_request
    def protect():
        if request.host != rp or not request.is_secure:
            abort(403)
        if request.method == "POST":
            if (not owner() or request.headers.get("Origin") != origin or not session.get("csrf")
                    or not hmac.compare_digest(session["csrf"].encode(), request.form.get("csrf", "").encode())):
                abort(403)

    @app.after_request
    def headers(response):
        response.headers.update({
            "Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                                       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        })
        return response

    @app.errorhandler(Exception)
    def failure(error):
        if isinstance(error, (Unavailable, WebAuthnException)):
            return page("failed"), 403
        if isinstance(error, HTTPException):
            return page("failed"), error.code
        logging.error("Owner verification or approval service unavailable")
        # Functions WSGI includes 5xx bodies in exceptions. Never render a
        # session-specific page (including CSRF form fields) on this path.
        return "Service unavailable. / Služba není dostupná.", 503

    @app.get("/")
    def home():
        if request.args.get("lang") in ("cs", "en"):
            session["lang"] = request.args["lang"]
        elif "lang" not in session:
            session["lang"] = request.accept_languages.best_match(["cs", "en"], "cs")
        if not owner():
            return page("login")
        return page("setup" if bootstrap else "code")

    @app.get("/static/<asset>")
    def asset(asset):
        types = {"passkey.js": "text/javascript", "owner.css": "text/css"}
        if asset not in types:
            abort(404)
        # The Functions WSGI adapter buffers iterators without closing files.
        with app.open_resource("static/" + asset) as stream:
            return stream.read(), {"Content-Type": types[asset]}

    @app.get("/login")
    def login():
        lang = session.get("lang", "cs")
        session.clear()
        flow, url = google.start()
        session.update(flow=flow, lang=lang)
        return redirect(url)

    @app.get("/callback")
    def callback():
        flow = session.pop("flow", None)
        if not google.verify(flow, request.args.get("state", ""), request.args.get("code", "")):
            abort(403)
        session.update(owner=identity, until=time.time() + 600, sid=secrets.token_urlsafe(), csrf=secrets.token_urlsafe())
        return redirect("/", 303)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect("/", 303)

    if bootstrap:
        # Enrollment produces public material for an administrator. There is no
        # API to install it, and no decision route in this mode.
        @app.post("/setup")
        def setup():
            provided = request.form.get("secret", "")
            if len(provided) < 32 or not hmac.compare_digest(hashlib.sha256(provided.encode()).hexdigest(), bootstrap):
                abort(403)
            options = generate_registration_options(
                rp_id=rp, rp_name="Agent Mail Guard", user_name=approvals.mailbox,
                authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UV))
            session.update(enroll=bytes_to_base64url(options.challenge), enroll_until=time.time() + 120)
            return page("register", options=json.loads(options_to_json(options)))

        @app.post("/register")
        def register():
            challenge = session.pop("enroll", None)
            if not challenge or session.pop("enroll_until", 0) <= time.time():
                abort(403)
            result = verify_registration_response(
                credential=request.form["credential"], expected_challenge=base64url_to_bytes(challenge),
                expected_origin=origin, expected_rp_id=rp, require_user_verification=True)
            credential = bytes_to_base64url(result.credential_id)
            public_key = bytes_to_base64url(result.credential_public_key)
            try:
                passkey(credential, public_key)  # Display only what both services accept when pinned.
            except ValueError:
                raise Unavailable() from None
            return page("keys", credential=credential, public_key=public_key)

        return app

    @app.post("/review")
    def review():
        item = approvals.review(request.form.get("code", ""), session["sid"])
        options = generate_authentication_options(
            rp_id=rp, challenge=base64url_to_bytes(item["challenge"]), user_verification=UV,
            allow_credentials=[PublicKeyCredentialDescriptor(id=key_id)])
        scope = item["scope"]
        operation = scope.get("operation", "history")
        if operation not in ("history", "attachment"):
            raise Unavailable()
        last = date.fromisoformat(scope["end_date"]) - timedelta(days=1) if operation == "history" else None
        return page("review", mailbox=approvals.mailbox, scope=scope, last=last, expires=timestamp(item["expires"]),
                    options=json.loads(options_to_json(options)))

    @app.post("/deny")
    def deny():
        approvals.decide(session["sid"], request.form["challenge"], False)
        return page("denied")

    @app.post("/approve")
    def approve():
        challenge = request.form["challenge"]
        try:
            raw = json.loads(request.form.get("credential", ""))
            assertion = verify_authentication_response(
                credential=raw, expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=rp, expected_origin=origin, credential_public_key=public_key,
                credential_current_sign_count=0, require_user_verification=True)
            if not hmac.compare_digest(assertion.credential_id, key_id):
                raise Unavailable()
            # The guard verifies these fields again with its own pinned key.
            signed = dict(id=raw["id"], rawId=raw["rawId"], type=raw["type"],
                          response={k: raw["response"][k] for k in ("clientDataJSON", "authenticatorData", "signature")})
        except (WebAuthnException, Unavailable, ValueError, KeyError, TypeError):
            approvals.decide(session["sid"], challenge, False)
            raise Unavailable() from None
        # The durable compare-and-set also checks the exact challenge issued
        # for this session and this review, even if another tab has intervened.
        approvals.decide(session["sid"], challenge, True, signed)
        return page("approved")

    return app
