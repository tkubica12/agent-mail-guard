"""Owner site: Google sign-in, one-time passkey enrollment and per-request decisions.

It writes only to the shared decision store. The guard pins the passkey and
verifies every decision with its own anchors; nothing here grants access.
"""

import hmac
import json
import logging
import os
import secrets
import time
from datetime import date, timedelta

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

from guard.approval import Approvals, Unavailable, decode, digest, encode, passkey, timestamp
from guard.enrollment import MAX_PROPOSAL, PROPOSAL_TTL, nonce, registered, registration_json, settings
from .oidc import RETRY, Google

UV = UserVerificationRequirement.REQUIRED


def session_key(secret, origin, mailbox):
    """Cookie signing key derived from the Google client secret."""
    info = json.dumps(["agent-mail-guard/session/v1", origin, mailbox]).encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret.encode()).hex()


def create_app():
    approvals = Approvals.configured(azure=bool(os.getenv("MAIL_APPROVAL_BLOB_URL")))
    origin, rp, mailbox = approvals.origin, approvals.rp, approvals.mailbox
    client, email = settings()
    google = Google(origin, client, os.environ["GOOGLE_CLIENT_SECRET"], email)
    identity = digest([origin, mailbox, client, email])
    app = Flask(__name__, static_folder=None)
    app.config.update(SECRET_KEY=session_key(google.secret, origin, mailbox), SESSION_COOKIE_NAME="__Host-approval",
                      SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_REFRESH_EACH_REQUEST=False, PERMANENT_SESSION_LIFETIME=timedelta(minutes=10),
                      MAX_CONTENT_LENGTH=65536)

    def owner():
        return session.get("owner") == identity and session.get("until", 0) > time.time()

    def page(view, **kwargs):
        lang = session.get("lang", "cs")
        return render_template("page.html", lang=lang, t=lambda cs, en: cs if lang == "cs" else en,
                               view=view, signed_in=owner(), **kwargs)

    def shared():
        """State the guard publishes, plus a pending enrollment. Advisory: anyone with store access can change it."""
        state = approvals.store.read(approvals.owner_key)
        return state if isinstance(state, dict) else {}

    def issuer(state):
        try:
            return Ed25519PublicKey.from_public_bytes(decode(state["issuer"]))
        except (KeyError, TypeError, ValueError):
            raise Unavailable() from None

    def credential(state):
        """The pinned passkey, else a confirmed enrollment the guard has not pinned yet."""
        pinned, proposal = state.get("passkey"), state.get("proposal")
        if isinstance(pinned, dict):
            found = pinned
        elif (isinstance(proposal, dict) and "id_token" in proposal and proposal.get("issuer") == state.get("issuer")
              and type(proposal.get("created")) is int and proposal["created"] > time.time() - PROPOSAL_TTL):
            found = proposal
        else:
            return None
        return passkey(found.get("credential_id"), found.get("public_key"))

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
                                       "form-action 'self' https://accounts.google.com; frame-ancestors 'none'; "
                                       "base-uri 'none'",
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
        state = shared()
        if "issuer" not in state:
            return page("waiting")
        if credential(state) is None:
            options = generate_registration_options(
                rp_id=rp, rp_name="Agent Mail Guard", user_id=bytes.fromhex(digest([origin, mailbox])),
                user_name=email, user_display_name=f"{email} · {mailbox}", challenge=secrets.token_bytes(32),
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UV))
            session.update(enroll=encode(options.challenge), enroll_until=time.time() + 300)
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
        flow, url = google.start()
        session.update(flow=flow, lang=lang)
        return redirect(url)

    @app.get("/callback")
    def callback():
        flow = session.pop("flow", None)
        if (flow and flow["silent"] and request.args.get("error") in RETRY
                and hmac.compare_digest(flow["state"].encode(), request.args.get("state", "").encode())):
            retry, url = google.start(flow["nonce"], purpose=flow["purpose"])
            session["flow"] = dict(retry, challenge=flow.get("challenge"))
            return redirect(url)
        pinned = shared().get("passkey")
        sub = session.get("sub") if flow and flow["purpose"] == "enroll" else (
            pinned.get("sub") if isinstance(pinned, dict) else None)
        verified = google.verify(flow, request.args.get("state", ""), request.args.get("code", ""), sub=sub)
        if verified is None:
            abort(403)
        token, claims = verified
        if flow["purpose"] == "login":
            session.update(owner=identity, sub=claims["sub"], until=time.time() + 600, sid=secrets.token_urlsafe(),
                           csrf=secrets.token_urlsafe())
            return redirect("/", 303)
        if not owner():
            abort(403)

        def confirm(state):
            state = state if isinstance(state, dict) else {}
            proposal = state.get("proposal")
            if state.get("passkey") or not isinstance(proposal, dict) or proposal.get("challenge") != flow["challenge"]:
                raise Unavailable()
            return dict(state, proposal=dict(proposal, id_token=token))

        approvals.store.update(approvals.owner_key, confirm, {})
        session["enrolled"] = True
        return redirect("/", 303)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect("/", 303)

    @app.post("/register")
    def register():
        challenge = session.pop("enroll", None)
        if not challenge or session.pop("enroll_until", 0) <= time.time():
            abort(403)
        try:
            registration = registration_json(json.loads(request.form.get("credential", "")))
        except ValueError:
            raise Unavailable() from None
        found = registration and registered(registration, challenge, origin, rp)
        if not found:
            raise Unavailable()
        public = shared().get("issuer")
        proposal = dict(issuer=public, challenge=challenge, registration=registration, credential_id=found[0],
                        public_key=found[1], created=int(time.time()))
        if not isinstance(public, str) or len(json.dumps(proposal)) > MAX_PROPOSAL - 4096:
            raise Unavailable()  # leaves room for Google's ID token

        def propose(state):
            state = state if isinstance(state, dict) else {}
            if state.get("passkey") or state.get("issuer") != public:
                raise Unavailable()
            return dict(state, proposal=proposal)

        approvals.store.update(approvals.owner_key, propose, {})
        # Google confirms the owner again, now committing to this exact passkey.
        flow, url = google.start(nonce(origin, mailbox, public, *found, challenge), purpose="enroll", silent=True)
        session["flow"] = dict(flow, challenge=challenge)
        return redirect(url, 303)

    @app.post("/review")
    def review():
        state = shared()
        key = credential(state)
        if key is None:
            raise Unavailable()
        item = approvals.review(request.form.get("code", ""), session["sid"], issuer(state))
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
        approvals.decide(session["sid"], request.form["challenge"], False, issuer(shared()))
        return page("denied")

    @app.post("/approve")
    def approve():
        challenge = request.form["challenge"]
        state = shared()
        public = issuer(state)
        try:
            key = credential(state)
            raw = json.loads(request.form.get("credential", ""))
            result = verify_authentication_response(
                credential=raw, expected_challenge=decode(challenge), expected_rp_id=rp, expected_origin=origin,
                credential_public_key=key[1], credential_current_sign_count=0, require_user_verification=True)
            if not hmac.compare_digest(result.credential_id, key[0]):
                raise Unavailable()
            signed = dict(id=raw["id"], rawId=raw["rawId"], type=raw["type"],
                          response={k: raw["response"][k] for k in ("clientDataJSON", "authenticatorData", "signature")})
        except (WebAuthnException, Unavailable, ValueError, KeyError, TypeError):
            approvals.decide(session["sid"], challenge, False, public)
            raise Unavailable() from None
        # The guard verifies these fields again with the passkey it pinned itself.
        approvals.decide(session["sid"], challenge, True, public, signed)
        return page("approved")

    return app
