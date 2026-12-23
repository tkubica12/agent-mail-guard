"""Owner site: Google sign-in, one-time passkey enrollment and per-request decisions.

The site gets the public anchors directly from the guard, never from the
shared decision store. The guard independently verifies every decision.
"""

import hmac
import http.client
import json
import logging
import os
import re
import secrets
import time
from datetime import date, timedelta
from urllib.error import HTTPError, URLError
from urllib.request import Request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, abort, redirect, render_template, request, session
from webauthn import (
    generate_authentication_options, generate_registration_options, options_to_json, verify_authentication_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement,
)
from werkzeug.exceptions import HTTPException

from guard.approval import Approvals, Unavailable, decode, digest, passkey, timestamp
from guard.azure import managed_identity_token, open_request
from guard.enrollment import (
    CHALLENGE, MAX_ENROLLMENT, local_site_token, login_nonce, nonce, registered, registration_json, settings,
)
from .oidc import RETRY, Failure, Google, stage

UV = UserVerificationRequirement.REQUIRED
GUARD_STATUS = {401: "guard-401", 404: "guard-404"}


def session_key(secret, origin, mailbox):
    """Cookie signing key derived from the Google client secret."""
    info = json.dumps(["agent-mail-guard/session/v1", origin, mailbox]).encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret.encode()).hex()


def create_app():
    azure = bool(os.getenv("WEBSITE_HOSTNAME") or os.getenv("MAIL_APPROVAL_BLOB_URL"))
    approvals = Approvals.configured(azure=azure)
    origin, rp, mailbox = approvals.origin, approvals.rp, approvals.mailbox
    client, email = settings()
    google = Google(origin, client, os.environ["GOOGLE_CLIENT_SECRET"], email)
    guard = os.environ["MAIL_APPROVAL_GUARD_URL"]
    if azure:
        resource = os.environ["MAIL_APPROVAL_GUARD_RESOURCE"]
        if not re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", guard) or not resource.strip():
            raise ValueError("Fixed HTTPS guard origin and resource required")
    else:
        if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", guard):
            raise ValueError("Local enrollment requires a trusted loopback guard")
        site_token = local_site_token()
    identity = digest([origin, mailbox, client, email, guard])
    app = Flask(__name__, static_folder=None)
    app.config.update(SECRET_KEY=session_key(google.secret, origin, mailbox), SESSION_COOKIE_NAME="__Host-approval",
                      SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_REFRESH_EACH_REQUEST=False, PERMANENT_SESSION_LIFETIME=timedelta(minutes=10),
                      MAX_CONTENT_LENGTH=65536)

    def owner():
        return session.get("owner") == identity and session.get("until", 0) > time.time()

    def page(view, **kwargs):
        lang = session.get("lang", "cs")
        # Pages at /callback use no-referrer, so a POST from them would carry a null Origin.
        signed_in = owner() and request.path != "/callback"
        return render_template("page.html", lang=lang, t=lambda cs, en: cs if lang == "cs" else en,
                               view=view, signed_in=signed_in, **kwargs)

    def sync(**fields):
        with stage("identity"):
            token = managed_identity_token(resource) if azure else site_token
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
        req = Request(guard + "/api/owner_enrollment", data=json.dumps(fields).encode(), headers=headers)
        try:
            with open_request(req, timeout=30) as response:
                if response.status != 200:
                    raise Unavailable()
                raw = response.read(MAX_ENROLLMENT)
        except HTTPError as exc:
            if exc.code == 403:
                raise Unavailable() from None
            if exc.code == 429:
                abort(429)
            raise Failure(GUARD_STATUS.get(exc.code, "guard-5xx" if exc.code >= 500 else "guard-http")) from None
        except (OSError, http.client.HTTPException) as exc:
            reason = exc.reason if isinstance(exc, URLError) else exc
            raise Failure("guard-timeout" if isinstance(reason, TimeoutError) else "guard-network") from None
        with stage("guard-reply"):
            result = json.loads(raw)
            Ed25519PublicKey.from_public_bytes(decode(result["issuer"]))
            if "challenge" in result:
                if not re.fullmatch(CHALLENGE, result["challenge"]) or not time.time() < result["expires"] <= time.time() + 360:
                    raise Unavailable()
            elif not passkey(result["credential_id"], result["public_key"]):
                raise Unavailable()
        return result

    def issuer():
        if not session.get("credential_id"):
            raise Unavailable()
        return Ed25519PublicKey.from_public_bytes(decode(session["issuer"]))

    def credential():
        key = passkey(session.get("credential_id"), session.get("public_key"))
        if not key:
            raise Unavailable()
        return key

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
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer" if request.path == "/callback" else "same-origin",
            "X-Frame-Options": "DENY", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                                       "form-action 'self' https://accounts.google.com; frame-ancestors 'none'; "
                                       "base-uri 'none'",
        })
        return response

    @app.errorhandler(Exception)
    def failure(error):
        if isinstance(error, (Unavailable, WebAuthnException)):
            return page("failed"), 403
        if isinstance(error, HTTPException):
            return page("limited" if error.code == 429 else "failed"), error.code
        phase = error.phase if isinstance(error, Failure) else "site"
        logging.error("Owner verification or approval service unavailable: %s", phase)
        lang = session.get("lang", "cs")
        # No session data or forms: only the fixed phase label and a link to start again.
        return render_template("page.html", lang=lang, t=lambda cs, en: cs if lang == "cs" else en,
                               view="unavailable", signed_in=False, phase=phase), 503

    @app.get("/")
    def home():
        if request.args.get("lang") in ("cs", "en"):
            session["lang"] = request.args["lang"]
        elif "lang" not in session:
            session["lang"] = request.accept_languages.best_match(["cs", "en"], "cs")
        if not owner():
            return page("login")
        if not session.get("credential_id"):
            if not session.get("enroll") or session["enroll_until"] <= time.time():
                session.clear()
                return page("login")
            options = generate_registration_options(
                rp_id=rp, rp_name="Agent Mail Guard", user_id=bytes.fromhex(digest([origin, mailbox])),
                user_name=email, user_display_name=f"{email} · {mailbox}", challenge=decode(session["enroll"]),
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UV))
            return page("enroll", options=json.loads(options_to_json(options)))
        return page("code", enrolled=session.pop("enrolled", False))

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
        challenge = secrets.token_urlsafe(32)
        flow, url = google.start(login_nonce(origin, mailbox, challenge))
        session.update(flow=dict(flow, challenge=challenge), lang=lang)
        return redirect(url)

    @app.get("/callback")
    def callback():
        flow = session.pop("flow", None)
        if (owner() and flow and flow["silent"] and time.time() < flow["expires"] and request.args.get("error") in RETRY
                and hmac.compare_digest(flow["state"].encode(), request.args.get("state", "").encode())):
            retry, url = google.start(flow["nonce"], purpose=flow["purpose"])
            session["flow"] = dict(flow, **retry)
            return redirect(url)
        sub = session.get("sub") if flow and flow["purpose"] == "enroll" else None
        verified = google.verify(flow, request.args.get("state", ""), request.args.get("code", ""), sub=sub)
        if verified is None:
            abort(403)
        token, claims = verified
        challenge = flow["challenge"]
        if flow["purpose"] == "login":
            result = sync(challenge=challenge, id_token=token)
            session.update(owner=identity, sub=claims["sub"], until=time.time() + 600, sid=secrets.token_urlsafe(),
                           csrf=secrets.token_urlsafe(), issuer=result["issuer"])
            if "challenge" in result:
                session.update(enroll=result["challenge"], enroll_until=result["expires"])
                return redirect("/", 303)
        else:
            if not owner() or time.time() >= session["enroll_until"]:
                abort(403)
            with stage("draft-read"):
                draft = approvals.store.read(approvals.owner_key)
            if digest(draft) != flow["draft"]:
                raise Unavailable()
            result = sync(challenge=challenge, id_token=token, registration=draft)
            if (result["issuer"] != session["issuer"] or "challenge" in result or
                    nonce(origin, mailbox, result["issuer"], result["credential_id"],
                          result["public_key"], challenge) != flow["nonce"]):
                raise Unavailable()
            with stage("draft-clear"):
                approvals.store.update(approvals.owner_key, lambda current: {} if current == draft else current, {})
            session["enrolled"] = True
        session.update(credential_id=result["credential_id"], public_key=result["public_key"])
        return redirect("/", 303)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect("/", 303)

    @app.post("/register")
    def register():
        challenge = session.get("enroll")
        if not challenge or session["enroll_until"] <= time.time() or session.get("credential_id"):
            abort(403)
        try:
            registration = registration_json(json.loads(request.form.get("credential", "")))
        except ValueError:
            raise Unavailable() from None
        found = registration and registered(registration, challenge, origin, rp)
        if not found:
            raise Unavailable()
        session.pop("enroll")
        # Only the public registration crosses the redirect via storage. Its digest stays in the signed session.
        with stage("draft-save"):
            approvals.store.update(approvals.owner_key, lambda _: registration, {})
        flow, url = google.start(nonce(origin, mailbox, session["issuer"], *found, challenge),
                                 purpose="enroll", silent=True)
        session["flow"] = dict(flow, challenge=challenge, draft=digest(registration))
        return redirect(url, 303)

    @app.post("/review")
    def review():
        key = credential()
        public = issuer()
        with stage("decisions"):
            item = approvals.review(request.form.get("code", ""), session["sid"], public)
        options = generate_authentication_options(
            rp_id=rp, challenge=decode(item["challenge"]), user_verification=UV,
            allow_credentials=[PublicKeyCredentialDescriptor(id=key[0])])
        scope = item["scope"]
        operation = scope.get("operation", "history")
        if operation not in ("history", "attachment"):
            raise Unavailable()
        last = date.fromisoformat(scope["end_date"]) - timedelta(days=1) if operation == "history" else None
        return page("review", mailbox=mailbox, scope=scope, last=last, expires=timestamp(item["expires"]),
                    options=json.loads(options_to_json(options)))

    @app.post("/deny")
    def deny():
        challenge, public = request.form["challenge"], issuer()
        with stage("decisions"):
            approvals.decide(session["sid"], challenge, False, public)
        return page("denied")

    @app.post("/approve")
    def approve():
        challenge = request.form["challenge"]
        public = issuer()
        try:
            key = credential()
            raw = json.loads(request.form.get("credential", ""))
            result = verify_authentication_response(
                credential=raw, expected_challenge=decode(challenge), expected_rp_id=rp, expected_origin=origin,
                credential_public_key=key[1], credential_current_sign_count=0, require_user_verification=True)
            if not hmac.compare_digest(result.credential_id, key[0]):
                raise Unavailable()
            signed = dict(id=raw["id"], rawId=raw["rawId"], type=raw["type"],
                          response={k: raw["response"][k] for k in ("clientDataJSON", "authenticatorData", "signature")})
        except (WebAuthnException, Unavailable, ValueError, KeyError, TypeError):
            with stage("decisions"):
                approvals.decide(session["sid"], challenge, False, public)
            raise Unavailable() from None
        # The guard verifies these fields again with the passkey it pinned itself.
        with stage("decisions"):
            approvals.decide(session["sid"], challenge, True, public, signed)
        return page("approved")

    return app
