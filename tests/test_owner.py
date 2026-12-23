"""Owner site with a synthetic Google issuer and software authenticator; real signature and policy checks."""

import asyncio
import base64
import html
import http.client
import importlib
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import azure.functions as func
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from waitress import create_server
from webauthn.helpers import bytes_to_base64url as encode

import function_app
import local_server
from approval_site import create_app
from approval_site.oidc import PHASES
from authenticator import GOOGLE, GoogleIssuer, TestKey, sha
from guard.approval import Approvals, digest
from guard.enrollment import GOOGLE_KEYS, Trust, enrollment_response, local_site_token, nonce
from guard.model import Attachment, Message
from guard.quota import SQLiteStore
from guard.service import Guard, Policy
from test_documents import CSV, parsed
from test_exceptions import ORIGIN, REQUEST, fixture, google, post, settings
from test_quota import Blob

AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"
CODE = "4/synthetic-authorization-code"


def options(response):
    return json.loads(html.unescape(re.search("data-options='([^']+)'", response.text)[1]))


def draft():
    """Untrusted public registration waiting for the second callback."""
    state = Approvals.configured(azure=False)
    return state, state.store.read(state.owner_key) or {}


class Entry:
    """A browser that reaches the site only through the packaged Functions entry point."""

    def __init__(self, function):
        self.function, self.cookie = function.get_user_function(), ""

    def __call__(self, path, **form):
        headers = {"Host": "owner.example.org", "Cookie": self.cookie}
        if form:
            headers.update({"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN})
        response = self.function(func.HttpRequest(method="POST" if form else "GET", url=ORIGIN + path,
                                                  body=urlencode(form).encode(), headers=headers))
        if "Set-Cookie" in response.headers:
            self.cookie = response.headers["Set-Cookie"].split(";", 1)[0]
        response.text = response.get_body().decode()
        return response


class Site(unittest.TestCase):
    """Browser helpers for the owner site."""

    def get(self, path):
        return self.browser.get(path, base_url=ORIGIN)

    def form(self, path, *, origin=ORIGIN, **data):
        if "csrf" not in data:
            data["csrf"] = self.csrf
        return self.browser.post(path, base_url=ORIGIN, headers={"Origin": origin}, data=data)

    def authorize(self, location, *, google=GOOGLE, error=None, **claims):
        """Google's redirect back to the site for the authorization request at location."""
        url = urlsplit(location)
        query = parse_qs(url.query)
        self.assertEqual(f"{url.scheme}://{url.netloc}{url.path}", AUTHORIZE)
        self.assertEqual(query["scope"], ["openid email"])
        self.assertEqual(query["redirect_uri"], [ORIGIN + "/callback"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertNotIn(self.env["GOOGLE_CLIENT_SECRET"], location)
        state = query["state"][0]
        if error:
            return self.get(f"/callback?error={error}&state={state}")
        token = google.token(query["nonce"][0], **claims)

        def exchange(req, timeout):
            self.assertEqual(req.full_url, "https://oauth2.googleapis.com/token")
            form = parse_qs(req.data.decode())
            self.assertEqual(encode(sha(form["code_verifier"][0].encode())), query["code_challenge"][0])
            self.assertEqual(form["client_secret"], [self.env["GOOGLE_CLIENT_SECRET"]])
            return io.BytesIO(json.dumps(dict(id_token=token, access_token="not-for-client")).encode())

        with patch("approval_site.oidc.open_request", side_effect=exchange):
            result = self.get("/callback?code=sample&state=" + state)
        self.assertNotIn("not-for-client", str(result.headers) + result.text)
        self.assertNotIn(token, str(result.headers) + result.text)
        return result

    def login(self, **claims):
        start = self.get("/login")
        self.assertEqual(start.status_code, 302)
        self.assertNotIn("login_hint", parse_qs(urlsplit(start.location).query))
        self.assertNotIn(GOOGLE.email, str(parse_qs(urlsplit(start.location).query)))
        self.assertNotIn("prompt", parse_qs(urlsplit(start.location).query))
        result = self.authorize(start.location, **claims)
        if result.status_code == 303:
            self.csrf = re.search('name="csrf" value="([^"]+)"', self.get("/").text)[1]
        return result

    def enroll(self, key):
        """The first sign-in: create a passkey on this device, then confirm it with Google."""
        challenge = options(self.get("/"))["challenge"]
        start = self.form("/register", credential=key.response(challenge, enroll=True))
        self.assertEqual(start.status_code, 303)
        self.assertEqual(parse_qs(urlsplit(start.location).query)["prompt"], ["none"])
        self.assertEqual(parse_qs(urlsplit(start.location).query)["login_hint"], [GOOGLE.email])
        self.assertEqual(self.authorize(start.location).status_code, 303)
        page = self.get("/")
        self.assertIn('class="notice"', page.text)
        self.assertIn('action="/review"', page.text)

    def approve_on_site(self, user_code, key):
        challenge = options(self.form("/review", code=user_code))["challenge"]
        return self.form("/approve", challenge=challenge, credential=key.response(challenge))


class Owner(Site):
    """The owner site in the same process as the guard."""

    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.key = TestKey()
        env = dict(settings(self.tmp), GOOGLE_CLIENT_SECRET=secrets.token_urlsafe(),
                   MAIL_APPROVAL_SITE_TOKEN_FILE=str(Path(self.tmp) / "site-token"),
                   MAIL_APPROVAL_GUARD_URL="http://127.0.0.1:8080")
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        self.env = self.enterContext(patch.dict(os.environ, env, clear=True))
        self.site_token = local_site_token(create=True)
        self.enterContext(google())
        self.app = create_app()
        self.browser = self.app.test_client()
        self.provider = fixture()
        self.configured = self.enterContext(patch("guard.http.configured",
            side_effect=lambda: Guard(self.provider, Policy.from_env())))
        self.channel = self.enterContext(patch("approval_site.open_request", side_effect=self.guard_request))

    def guard_request(self, req, timeout):
        self.assertEqual(req.full_url, self.env["MAIL_APPROVAL_GUARD_URL"] + "/api/owner_enrollment")
        self.assertEqual(req.get_method(), "POST")
        if "MAIL_APPROVAL_BLOB_URL" in self.env:
            self.assertEqual(req.get_header("Authorization"), "Bearer site-token")
            result = function_app.owner_enrollment(func.HttpRequest(
                method="POST", url=req.full_url, body=req.data, headers={"x-ms-client-principal-id": "site",
                                                                       "x-ms-client-principal-idp": "aad"}))
            status, raw = result.status_code, result.get_body()
        else:
            self.assertEqual(req.get_header("Authorization"), "Bearer " + self.site_token)
            status, data = enrollment_response(req.data, azure=False)
            raw = json.dumps(data).encode()
        if status != 200:
            raise HTTPError(req.full_url, status, "Rejected", {}, None)
        response = io.BytesIO(raw)
        response.status = status
        return response

    def ready(self):
        if 'action="/register"' in self.get("/").text:
            self.enroll(self.key)

    def review(self):
        item = post("prepare_exception", **REQUEST)[1]
        self.ready()
        page = self.form("/review", code=item["user_code"])
        self.assertEqual(page.status_code, 200)
        self.assertIn("2023-05-01 – 2023-05-11", page.text)
        self.assertIn("UTC", page.text)
        self.assertIn("Pobyt", page.text)
        self.assertIn("Bez příloh", page.text)
        self.assertNotIn(item["request_id"], page.text)
        args = options(page)
        self.assertEqual(args["userVerification"], "required")
        self.assertEqual(args["allowCredentials"], [dict(id=encode(self.key.raw_id), type="public-key")])
        return args["challenge"], dict(request_id=item["request_id"])

    def test_site_and_identity_boundaries(self):
        self.assertEqual(self.browser.get("/", base_url="https://other.example.org").status_code, 403)
        self.assertEqual(self.browser.get("/", base_url="http://owner.example.org").status_code, 403)
        self.assertEqual(self.form("/review", csrf="x", code="ABCD2345").status_code, 403)
        self.assertEqual(self.get("/api/read").status_code, 404)
        self.assertEqual(self.get("/callback?state=unknown&code=sample").status_code, 403)
        now = int(time.time())
        rejected = dict(other_account=dict(email="other@example.org"), unverified=dict(email_verified=False),
                        no_verification=dict(email_verified=None), no_email=dict(email=None),
                        nonce=dict(nonce="other"), azp=dict(azp="other"), aud=dict(aud="other"),
                        iss=dict(iss="https://other.example.org"), expired=dict(exp=now - 120),
                        empty_subject=dict(sub=""), future=dict(iat=now + 600), signer=dict(google=GoogleIssuer()))
        for name, claims in rejected.items():
            with self.subTest(name):
                self.assertEqual(self.login(**claims).status_code, 403)
                self.assertIn('href="/login"', self.get("/").text)
        self.channel.assert_not_called()
        self.assertEqual(self.login().status_code, 303)
        page = self.get("/?lang=en")
        self.assertIn("Create your passkey", page.text)
        self.assertIn('action="/register"', page.text)
        csp = page.headers["Content-Security-Policy"]
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("form-action 'self' https://accounts.google.com;", csp)
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        for flag in ("Secure", "HttpOnly", "SameSite=Lax", "__Host-approval"):
            self.assertIn(flag, page.headers["Set-Cookie"])
        self.assertEqual(self.form("/review", csrf="bad").status_code, 403)
        self.assertEqual(self.form("/review", origin="https://other.example.org").status_code, 403)
        self.assertEqual(self.form("/register", credential="{}").status_code, 403)
        self.assertEqual(self.form("/review", code="ABCD2345").status_code, 403)
        with patch("guard.quota.SQLiteStore.read", side_effect=OSError("private")), \
                self.assertLogs(level="ERROR") as logs:
            result = self.login()
        self.assertEqual(result.status_code, 503)
        for sensitive in ("private", self.csrf, "ABCD2345"):
            self.assertNotIn(sensitive, str(logs.output) + result.text)
        self.login()
        self.assertEqual(self.form("/logout").status_code, 303)
        self.assertEqual(self.form("/review", code="ABCD2345").status_code, 403)

    def test_first_sign_in_enrolls_one_passkey(self):
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="false")
        self.login(sub="first-sub")
        trust = Trust.configured(Approvals.configured(azure=False), azure=False)
        issuer = encode(trust.anchors()[0].public_bytes_raw())
        args = options(self.get("/?lang=en"))
        self.assertEqual(args["authenticatorSelection"],
                         dict(residentKey="required", requireResidentKey=True, userVerification="required"))
        self.assertEqual((args["rp"]["id"], args["user"]["name"]), ("owner.example.org", GOOGLE.email))
        self.assertEqual(args["user"]["id"], encode(bytes.fromhex(digest([ORIGIN, "sample"]))))
        long_id = TestKey()
        long_id.raw_id = bytes(1024)
        for key, ceremony in ((self.key, dict(uv=False)), (self.key, dict(origin="https://other.example.org")),
                              (self.key, dict(rp="other.example.org")), (long_id, {})):
            challenge = options(self.get("/"))["challenge"]
            self.assertEqual(self.form("/register", credential=key.response(challenge, enroll=True, **ceremony)).status_code, 403)
            self.assertFalse(draft()[1])

        challenge = options(self.get("/"))["challenge"]
        created = self.key.response(challenge, enroll=True)
        start = self.form("/register", credential=created)
        self.assertEqual(start.status_code, 303)
        query = parse_qs(urlsplit(start.location).query)
        self.assertEqual(query["prompt"], ["none"])
        binding = nonce(ORIGIN, "sample", issuer, encode(self.key.raw_id), encode(self.key.cose), challenge)
        self.assertEqual(query["nonce"], [binding])
        self.assertEqual(draft()[1], json.loads(created))
        self.assertEqual(self.form("/register", credential=created).status_code, 403)  # one registration per challenge
        self.assertIsNone(trust.anchors()[1])

        # Without an active Google session the same confirmation continues interactively.
        retry = self.authorize(start.location, error="interaction_required")
        self.assertEqual(retry.status_code, 302)
        self.assertEqual(parse_qs(urlsplit(retry.location).query)["nonce"], [binding])
        self.assertNotIn("prompt", parse_qs(urlsplit(retry.location).query))
        self.assertEqual(self.authorize(retry.location, sub="other-sub").status_code, 403)
        self.assertNotIn("id_token", draft()[1])
        self.assertIsNone(trust.anchors()[1])

        self.login(sub="first-sub")
        challenge = options(self.get("/"))["challenge"]
        start = self.form("/register", credential=self.key.response(challenge, enroll=True))
        self.assertEqual(self.authorize(start.location, sub="first-sub").status_code, 303)
        self.assertEqual(trust.anchors()[1], (self.key.raw_id, self.key.cose))
        self.assertIn("Guard verified and saved your passkey", self.get("/").text)
        state, cleared = draft()
        self.assertFalse(cleared)
        self.assertIsNone(state.store.read(state.key))
        self.configured.assert_not_called()
        self.assertFalse(self.provider.calls)
        self.assertNotIn("id_token", str(trust.store.read(trust.key)))
        self.assertNotIn("data-options", self.get("/").text)
        self.assertEqual(self.form("/register", credential=TestKey().response(challenge, enroll=True)).status_code, 403)
        self.assertEqual(self.login(sub="other-sub").status_code, 403)
        self.assertEqual(self.login(sub="first-sub").status_code, 303)
        self.assertIn('action="/review"', self.get("/").text)

        self.env.update(MAIL_EXCEPTIONS="true", MAIL_MAX_AGE_DAYS="90")
        item = post("prepare_exception", **REQUEST)[1]
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")

    def test_no_false_confirmation_on_changed_draft_or_lost_response(self):
        self.login()
        challenge = options(self.get("/"))["challenge"]
        start = self.form("/register", credential=self.key.response(challenge, enroll=True))
        state, _ = draft()
        state.store.update(state.owner_key, lambda _: TestKey().assertion(challenge, enroll=True), {})
        self.assertEqual(self.authorize(start.location).status_code, 403)
        self.assertEqual(self.channel.call_count, 1)
        self.assertIsNone(Trust.configured(state, azure=False).anchors()[1])
        self.login()
        challenge = options(self.get("/"))["challenge"]
        start = self.form("/register", credential=self.key.response(challenge, enroll=True))

        def lost(req, timeout):
            self.guard_request(req, timeout)
            raise TimeoutError("private")

        with patch("approval_site.open_request", side_effect=lost), self.assertLogs(level="ERROR") as logs:
            result = self.authorize(start.location)
        self.assertEqual(result.status_code, 503)
        self.assertNotIn("notice", result.text)
        self.assertNotIn("private", str(logs.output))
        self.assertNotIn("id_token", draft()[1])
        self.assertEqual(self.login().status_code, 303)
        self.assertIn('action="/review"', self.get("/").text)
        self.configured.assert_not_called()

    def test_azure_site_enrolls_without_mail_or_quota(self):
        resource = "00000000-0000-0000-0000-000000000001"
        self.env.update(MAIL_APPROVAL_BLOB_URL="https://example.blob.core.windows.net/decisions",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust",
                        MAIL_APPROVAL_GUARD_URL="https://guard.example.org", MAIL_APPROVAL_GUARD_RESOURCE=resource,
                        MAIL_APPROVAL_SITE_OBJECT_ID="site", WEBSITE_HOSTNAME="guard.example.org",
                        ALLOWED_CALLER_OBJECT_IDS="agent", MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false",
                        MAIL_ATTACHMENT_ORIGINALS="false", MAIL_DAILY_OPERATIONS="1")
        for name in ("MAIL_APPROVAL_DB", "MAIL_APPROVAL_TRUST_DB", "MAIL_APPROVAL_SITE_TOKEN_FILE"):
            del self.env[name]
        remote = Blob()
        self.browser = create_app().test_client()
        with patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=remote), \
                patch("approval_site.managed_identity_token", return_value="site-token") as mi:
            self.login()
            self.enroll(self.key)
            self.login()
            self.assertIn('action="/review"', self.get("/").text)
            self.assertEqual(mi.call_count, 3)
            mi.assert_called_with(resource)
            state = Approvals.configured(azure=True)
            self.assertIsNone(state.store.read(state.key))
            self.assertEqual(Trust.configured(state, azure=True).anchors()[1], (self.key.raw_id, self.key.cose))
        self.assertNotIn("id_token", str(remote.data))
        self.configured.assert_not_called()
        self.assertFalse(self.provider.calls)

    def test_guard_key_service_failure_and_throttle_never_confirm_enrollment(self):
        self.login()
        challenge = options(self.get("/"))["challenge"]
        start = self.form("/register", credential=self.key.response(challenge, enroll=True))
        with patch("guard.enrollment.open_request", side_effect=[GOOGLE.serve(
                Request(GOOGLE_KEYS), 10), OSError("private")]), \
                self.assertLogs(level="ERROR") as logs:
            result = self.authorize(start.location)
        self.assertEqual(result.status_code, 503)
        self.assertNotIn("private", str(logs.output))
        self.assertIsNone(Trust.configured(draft()[0], azure=False).anchors()[1])
        with patch("approval_site.open_request", side_effect=HTTPError("", 429, "Slow down", {}, None)):
            self.assertEqual(self.login().status_code, 429)
        self.assertIn('href="/login"', self.get("/").text)
        self.login()
        self.enroll(self.key)
        self.configured.assert_not_called()

    def test_each_decision_requires_fresh_owner_verification(self):
        self.login()
        for attrs in (dict(uv=False), dict(origin="https://other.example.org"), dict(rp="other.example.org")):
            challenge, key = self.review()
            response = self.form("/approve", challenge=challenge, credential=self.key.response(challenge, **attrs))
            self.assertEqual(response.status_code, 403)
            self.assertEqual(post("exception_status", **key)[1], {"status": "denied"})
        self.assertFalse(self.provider.calls)

    def test_challenge_scope_replay_and_denial(self):
        self.login()
        challenge, first = self.review()
        credential = self.key.response(challenge)
        self.assertEqual(self.form("/deny", challenge=challenge).status_code, 200)
        self.assertEqual(self.form("/approve", challenge=challenge, credential=credential).status_code, 403)
        self.assertEqual(post("exception_status", **first)[1], {"status": "denied"})
        fresh, second = self.review()
        self.assertNotEqual(fresh, challenge)
        self.assertEqual(self.form("/approve", challenge=fresh, credential=credential).status_code, 403)
        self.assertEqual(post("exception_status", **second)[1], {"status": "denied"})
        challenge, key = self.review()
        self.assertEqual(self.form("/approve", challenge=challenge).status_code, 403)
        self.assertEqual(post("exception_status", **key)[1], {"status": "denied"})
        self.assertFalse(self.provider.calls)

    def test_fresh_session_cannot_use_previous_review_or_different_key(self):
        self.login()
        challenge, key = self.review()
        self.browser = self.app.test_client()
        self.login()
        self.assertEqual(self.form("/approve", challenge=challenge, credential=self.key.response(challenge)).status_code, 403)
        challenge, _ = self.review()
        self.assertEqual(self.form("/approve", challenge=challenge, credential=TestKey().response(challenge)).status_code, 403)
        self.assertEqual(post("exception_status", **key)[1], {"status": "denied"})
        self.assertFalse(self.provider.calls)

    def entry(self):
        """The packaged Functions entry point, imported with the current settings."""
        self.addCleanup(sys.modules.pop, "approval_site.function_app", None)
        sys.modules.pop("approval_site.function_app", None)
        function, = importlib.import_module("approval_site.function_app").app.get_functions()
        trigger = function.get_bindings()[0].get_dict_repr()
        self.assertEqual((function.get_function_name(), trigger["route"], trigger["authLevel"]),
                         ("http_app_func", "/{*route}", func.AuthLevel.ANONYMOUS))
        return function

    def returning(self, location):
        """Google's redirect back to the site for the request at location, and a valid code exchange."""
        query = parse_qs(urlsplit(location).query)
        token = GOOGLE.token(query["nonce"][0])
        return (f"/callback?code={CODE}&state={query['state'][0]}",
                lambda req, timeout: io.BytesIO(json.dumps(dict(id_token=token)).encode()))

    def signed_in(self, function):
        browser = Entry(function)
        url, exchange = self.returning(browser("/login").headers["Location"])
        with patch("approval_site.oidc.open_request", side_effect=exchange):
            self.assertEqual(browser(url).status_code, 303)
        page = browser("/")
        return browser, re.search('name="csrf" value="([^"]+)"', page.text)[1], page

    def test_functions_entry_point_matches_the_platform_adapter_and_never_shows_its_page(self):
        function = self.entry()
        platform = func.WsgiMiddleware(self.app.wsgi_app)
        for path in ("/", "/?lang=en", "/static/passkey.js", "/static/owner.css", "/login", "/api/read"):
            request = func.HttpRequest(method="GET", url=ORIGIN + path, body=b"", headers={"Host": "owner.example.org"})
            ours, theirs = function.get_user_function()(request), platform.handle(request)
            self.assertEqual((ours.status_code, ours.mimetype, sorted(k for k, _ in ours.headers.items())),
                             (theirs.status_code, theirs.mimetype, sorted(k for k, _ in theirs.headers.items())))
            if path != "/login":
                self.assertEqual(ours.get_body(), theirs.get_body())
        for missing in ("GOOGLE_CLIENT_SECRET", "MAIL_APPROVAL_OWNER_EMAIL", "MAIL_APPROVAL_ORIGIN", "MAIL_MAILBOX_ID",
                        "MAIL_APPROVAL_GUARD_URL"):
            with self.subTest(missing), patch.dict(os.environ), self.assertLogs(level="ERROR") as logs:
                del os.environ[missing]
                response = Entry(self.entry())("/")
                self.assertEqual(response.status_code, 503)
                self.assertIn("Owner site not configured", response.text)
                self.assertEqual(logs.output, ["ERROR:root:Owner site configuration incomplete"])

    def test_functions_entry_point_enrolls_and_approves(self):
        browser, csrf, page = self.signed_in(self.entry())
        challenge = options(page)["challenge"]
        registered = browser("/register", csrf=csrf, credential=self.key.response(challenge, enroll=True))
        self.assertEqual(registered.status_code, 303)
        url, exchange = self.returning(registered.headers["Location"])
        with patch("approval_site.oidc.open_request", side_effect=exchange):
            confirmed = browser(url)
        self.assertEqual((confirmed.status_code, confirmed.headers["Referrer-Policy"]), (303, "no-referrer"))
        self.assertIn('class="notice"', browser("/").text)
        self.assertEqual(Trust.configured(draft()[0], azure=False).anchors()[1], (self.key.raw_id, self.key.cose))
        item = post("prepare_exception", **REQUEST)[1]
        challenge = options(browser("/review", csrf=csrf, code=item["user_code"]))["challenge"]
        approved = browser("/approve", csrf=csrf, challenge=challenge, credential=self.key.response(challenge))
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")

    def test_functions_entry_point_reports_only_a_fixed_phase(self):
        function, labels = self.entry(), set()

        def failed(response, phase, logs, *private):
            labels.add(phase)
            self.assertEqual(response.status_code, 503)
            self.assertIn(f"<code>{phase}</code>", response.text)
            self.assertIn('href="/"', response.text)
            self.assertNotIn("<form", response.text)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
            self.assertEqual(logs.output, ["ERROR:root:Owner verification or approval service unavailable: " + phase])
            seen = response.text + str([h for h in response.headers.items() if h[0] != "Set-Cookie"]) + str(logs.output)
            for value in ("private-detail", CODE, GOOGLE.email, self.env["GOOGLE_CLIENT_SECRET"], *private):
                self.assertNotIn(value, seen)

        def rejected(code, body=b"private-detail"):
            return HTTPError("https://example.org/private-detail", code, "private-detail", {}, io.BytesIO(body))

        def reply(raw):
            def respond(req, timeout):
                response = io.BytesIO(raw)
                response.status = 200
                return response
            return respond

        detail = "private-detail"
        google_failures = [
            ("google-code", rejected(400, b'{"error": "invalid_grant", "error_description": "private-detail"}')),
            ("google-client", rejected(401, b'{"error": "invalid_client"}')),
            ("google-client", rejected(400, b'{"error": "unauthorized_client"}')),
            ("google-client", rejected(401)),
            ("google-token", rejected(400, b'{"error": "invalid_request"}')),
            ("google-token", rejected(503)),
            ("google-token", URLError(TimeoutError(detail))),
            ("google-token", reply(b'{"error": "private-detail"}')),
        ]
        guard_failures = [
            ("guard-401", rejected(401)), ("guard-404", rejected(404)), ("guard-5xx", rejected(500)),
            ("guard-5xx", rejected(503)), ("guard-http", rejected(400)), ("guard-timeout", TimeoutError(detail)),
            ("guard-timeout", URLError(TimeoutError(detail))), ("guard-network", URLError(ConnectionRefusedError(detail))),
            ("guard-network", http.client.RemoteDisconnected(detail)), ("guard-network", ConnectionResetError(detail)),
            ("guard-reply", reply(b"private-detail")), ("guard-reply", reply(b'{"issuer": "private-detail"}')),
        ]
        for phase, effect in google_failures + [("google-keys", None)] + guard_failures:
            with self.subTest(phase, effect=type(effect).__name__):
                browser = Entry(function)
                url, exchange = self.returning(browser("/login").headers["Location"])
                google = effect if phase.startswith("google-") and effect is not None else exchange
                keys = OSError(detail) if phase == "google-keys" else GOOGLE.serve
                guard = effect if phase.startswith("guard-") else self.guard_request
                with patch("approval_site.oidc.open_request", side_effect=google) as exchanged, \
                        patch("guard.enrollment.open_request", side_effect=keys), \
                        patch("approval_site.open_request", side_effect=guard), self.assertLogs(level="ERROR") as logs:
                    response = browser(url)
                failed(response, phase, logs, parse_qs(urlsplit(url).query)["state"][0])
                self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
                with patch("approval_site.oidc.open_request", side_effect=exchange) as again:
                    self.assertEqual(browser(url).status_code, 403)  # the used callback is never replayed
                again.assert_not_called()
                self.assertEqual(exchanged.call_count, 1)

        for status, view in ((403, "Ověření se nezdařilo"), (429, "Příliš mnoho pokusů")):
            browser = Entry(function)
            url, exchange = self.returning(browser("/login").headers["Location"])
            with patch("approval_site.oidc.open_request", side_effect=exchange), \
                    patch("approval_site.open_request", side_effect=rejected(status)), self.assertNoLogs(level="ERROR"):
                response = browser(url)
            self.assertEqual(response.status_code, status)
            self.assertIn(view, response.text)
            self.assertNotIn("<form", response.text)

        state = draft()[0]
        trust = Trust.configured(state, azure=False)

        def failing(method, key):
            original = getattr(SQLiteStore, method)

            def call(store, name, *args):
                if name == key:
                    raise OSError(detail)
                return original(store, name, *args)

            return patch.object(SQLiteStore, method, call)

        def register(browser, csrf, page):
            challenge = options(page)["challenge"]
            return browser("/register", csrf=csrf, credential=self.key.response(challenge, enroll=True))

        browser, csrf, _ = self.signed_in(function)
        with patch("approval_site.generate_registration_options", side_effect=RuntimeError(detail)), \
                self.assertLogs(level="ERROR") as logs:
            failed(browser("/"), "site", logs, csrf)
        browser, csrf, page = self.signed_in(function)
        with failing("update", state.owner_key), self.assertLogs(level="ERROR") as logs:
            failed(register(browser, csrf, page), "draft-save", logs, csrf)
        for phase, step in (("draft-read", failing("read", state.owner_key)),
                            ("draft-clear", failing("update", state.owner_key))):
            browser, csrf, page = self.signed_in(function)
            url, exchange = self.returning(register(browser, csrf, page).headers["Location"])
            self.assertIsNone(trust.anchors()[1])
            with patch("approval_site.oidc.open_request", side_effect=exchange), step, \
                    self.assertLogs(level="ERROR") as logs:
                failed(browser(url), phase, logs, csrf)
        # Guard pinned the key before the draft could be cleared; the next sign-in continues normally.
        self.assertEqual(trust.anchors()[1], (self.key.raw_id, self.key.cose))
        browser, csrf, page = self.signed_in(function)
        self.assertIn('action="/review"', page.text)
        item = post("prepare_exception", **REQUEST)[1]
        with failing("update", state.key), self.assertLogs(level="ERROR") as logs:
            failed(browser("/review", csrf=csrf, code=item["user_code"]), "decisions", logs, csrf, item["user_code"])

        resource = "00000000-0000-0000-0000-000000000001"
        self.env.update(MAIL_APPROVAL_BLOB_URL="https://example.blob.core.windows.net/decisions",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust",
                        MAIL_APPROVAL_GUARD_URL="https://guard.example.org", MAIL_APPROVAL_GUARD_RESOURCE=resource,
                        WEBSITE_HOSTNAME="owner.example.org")
        browser = Entry(self.entry())
        url, exchange = self.returning(browser("/login").headers["Location"])
        with patch("approval_site.oidc.open_request", side_effect=exchange), \
                patch("approval_site.managed_identity_token", side_effect=OSError(detail)), \
                self.assertLogs(level="ERROR") as logs:
            failed(browser(url), "identity", logs)
        self.assertEqual(labels, set(PHASES))

    def test_file_review_rejects_missing_user_verification_and_denial(self):
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="true")
        self.provider.messages["a"] = Message("a", "Receipt", attachments=[Attachment("bill.csv", "text/csv", CSV)])
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        self.login()
        key = post("read", message_id="a")[1]["attachments"][0]["attachment_id"]
        for deny in (True, False):
            request = post("prepare_attachment", message_id="a", attachment_id=key)[1]
            self.ready()
            page = self.form("/review", code=request["user_code"])
            self.assertIn("Soubor nebude maskovaný", page.text)
            args = options(page)
            self.assertEqual(args["userVerification"], "required")
            challenge = args["challenge"]
            if deny:
                self.assertEqual(self.form("/deny", challenge=challenge).status_code, 200)
            else:
                response = self.key.response(challenge, uv=False)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=response).status_code, 403)
            self.assertEqual(post("attachment_status", request_id=request["request_id"])[1], dict(status="denied"))

    def test_stdio_file_preview_and_one_verified_original(self):
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false",
                        MAIL_ATTACHMENT_PREVIEWS="true", MAIL_ATTACHMENT_ORIGINALS="true")
        self.provider.messages["a"] = Message("a", "Receipt", "desk@example.org", attachments=[
            Attachment("bill.csv", "text/csv", b"other,total\npaper,10"), Attachment("bill.csv", "text/csv", CSV)])
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        token = secrets.token_urlsafe()
        path = Path(self.tmp) / "bearer"
        path.write_text(token)
        downloads = Path(self.tmp) / "sandbox"
        downloads.mkdir()
        server = create_server(local_server.application(token.encode()), host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        async def exercise():
            params = StdioServerParameters(command=sys.executable,
                args=[str(Path(__file__).resolve().parents[1] / "mail_reader.py")],
                env={"MAIL_GUARD_URL": f"http://127.0.0.1:{server.effective_port}", "MAIL_TOKEN_FILE": str(path),
                     "MAIL_GUARD_DOWNLOAD_DIR": str(downloads)})
            async with stdio_client(params) as streams, ClientSession(*streams) as session:
                await session.initialize()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                self.assertNotIn("mail_download_attachments", tools)
                self.assertNotIn("mail_prepare_exception", tools)
                batch = "mail_attachment_previews"
                selection = tools[batch].input_schema["properties"]["attachment_ids"]
                self.assertEqual((selection["minItems"], selection["maxItems"], selection["uniqueItems"]), (1, 5, True))

                async def call(name, **args):
                    result = await session.call_tool("mail_" + name, args)
                    self.assertFalse(result.is_error, str(result.content))
                    self.assertNotIn("content_base64", str(result.content))
                    return json.loads(result.content[0].text)

                items = (await call("read", message_id="a"))["attachments"]
                args = dict(message_id="a", attachment_id=items[1]["attachment_id"])
                self.assertIn("Čaj", str(await call("attachment_preview", **args)))
                ids = [item["attachment_id"] for item in reversed(items)]
                rows = (await call("attachment_previews", message_id="a", attachment_ids=ids))["results"]
                self.assertEqual([row["attachment_id"] for row in rows], ids)
                self.assertIn("Čaj", str(rows[0]))
                self.assertIn("paper", str(rows[1]))
                for changes in (dict(attachment_ids=ids*2), dict(all=True), dict(member_id="1"*64), dict(max_chars=0)):
                    response = await session.call_tool(batch, {**dict(message_id="a", attachment_ids=ids), **changes})
                    self.assertTrue(response.is_error)
                self.assertFalse(list(downloads.iterdir()))
                self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
                request = await call("prepare_attachment", **args)
                key = dict(request_id=request["request_id"])
                self.assertEqual(await call("attachment_status", **key), dict(status="pending"))
                self.assertEqual(list(downloads.iterdir()), [])
                self.get("/?lang=en")
                self.login()
                self.ready()
                page = self.form("/review", code=request["user_code"])
                for value in ("one original file", "not be redacted", "Attachment # 2", "bill.csv", "Receipt",
                              "desk@example.org", "text/csv", f"{len(CSV)} B", sha(CSV).hex(), "UTC"):
                    self.assertIn(value, page.text)
                self.assertNotIn("Čaj", page.text)
                challenge = options(page)["challenge"]
                self.assertEqual(self.form("/approve", challenge=challenge,
                                           credential=self.key.response(challenge)).status_code, 200)
                result = await call("attachment_status", **key)
                self.assertEqual(result["status"], "completed")
                saved, = downloads.iterdir()
                self.assertEqual(Path(result["path"]), saved)
                self.assertEqual(saved.suffix, ".bin")
                self.assertEqual(saved.read_bytes(), CSV)
                self.assertEqual(await call("attachment_status", **key), dict(status="consumed"))
        try:
            asyncio.run(asyncio.wait_for(exercise(), timeout=30))
        finally:
            server.task_dispatcher.shutdown()
            server.close()
            thread.join(timeout=5)

    def test_stdio_http_owner_and_single_retrieval(self):
        self.env.update(MAIL_MAX_RESULTS="7", MAIL_MAX_CHARS="5000")
        token = secrets.token_urlsafe()
        path = Path(self.tmp) / "bearer"
        path.write_text(token, encoding="ascii")
        server = create_server(local_server.application(token.encode()), host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        async def exercise():
            params = StdioServerParameters(
                command=sys.executable, args=[str(Path(__file__).resolve().parents[1] / "mail_reader.py")],
                env={"MAIL_GUARD_URL": f"http://127.0.0.1:{server.effective_port}", "MAIL_TOKEN_FILE": str(path)},
            )
            async with stdio_client(params) as streams, ClientSession(*streams) as session:
                await session.initialize()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                self.assertEqual(len(tools), 6)
                for name in ("mail_search", "mail_sync", "mail_prepare_exception"):
                    self.assertEqual(tools[name].input_schema["properties"]["max_results"]["maximum"], 7)
                self.assertIn("60 days", tools["mail_search"].description)
                self.assertEqual(tools["mail_read"].input_schema["properties"]["max_chars"]["maximum"], 5000)
                invalid = await session.call_tool("mail_search", {"query": "before:2023-10-01"})
                self.assertTrue(invalid.is_error)
                self.assertIn("Check mail_policy", invalid.content[0].text)
                self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())

                async def call(name, args):
                    result = await session.call_tool(name, args)
                    self.assertFalse(result.is_error, str(result.content))
                    return json.loads(result.content[0].text)

                item = await call("mail_prepare_exception", {**REQUEST, "max_results": 1})
                key = dict(request_id=item["request_id"])
                self.assertEqual(await call("mail_exception_status", key), {"status": "pending"})
                self.assertFalse(self.provider.calls)
                self.login()
                self.ready()
                challenge = options(self.form("/review", code=item["user_code"]))["challenge"]
                self.assertFalse(self.provider.calls)
                signed = self.key.response(challenge)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=signed).status_code, 200)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=signed).status_code, 403)
                self.assertFalse(self.provider.calls)
                result = await call("mail_exception_status", key)
                self.assertEqual(result["emails"][0]["body"], "Order 42")
                self.assertEqual(await call("mail_exception_status", key), {"status": "consumed"})
                self.assertEqual(len(self.provider.calls), 1)

        try:
            asyncio.run(asyncio.wait_for(exercise(), timeout=30))
        finally:
            server.task_dispatcher.shutdown()
            server.close()
            thread.join(timeout=5)


class SeparateHosts(Site):
    """The owner site and the guard run as separate processes with separate settings.

    They share only the decision store. Only the guard process can reach its trust store.
    """

    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.key = TestKey()
        shared = dict(MAIL_APPROVAL_DB=str(Path(self.tmp) / "approval.sqlite"), MAIL_APPROVAL_ORIGIN=ORIGIN,
                      MAIL_APPROVAL_SITE_TOKEN_FILE=str(Path(self.tmp) / "site-token"),
                      MAIL_MAILBOX_ID="sample", MAIL_APPROVAL_GOOGLE_CLIENT_ID=GOOGLE.client,
                      MAIL_APPROVAL_OWNER_EMAIL=GOOGLE.email)
        if "SYSTEMROOT" in os.environ:
            shared["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        # This process becomes the owner site only.
        self.env = self.enterContext(patch.dict(os.environ, dict(shared, GOOGLE_CLIENT_SECRET=secrets.token_urlsafe()),
                                                clear=True))
        self.enterContext(google())
        keys = Path(self.tmp) / "google-keys.json"
        keys.write_text(json.dumps(GOOGLE.jwks()), encoding="ascii")
        self.trust = Path(self.tmp) / "trust.sqlite"
        self.guard_env = dict(shared, MAIL_BACKEND="imap", MAIL_MAX_AGE_DAYS="60", MAIL_EXCEPTIONS="true",
                              MAIL_ATTACHMENT_ORIGINALS="true", MAIL_APPROVAL_TRUST_DB=str(self.trust),
                              SYNTHETIC_GOOGLE_KEYS=str(keys))
        self.token = secrets.token_urlsafe()
        (Path(self.tmp) / "bearer").write_text(self.token, encoding="ascii")

    def start_guard(self, **changes):
        tests = Path(__file__).resolve().parent
        env = {k: v for k, v in dict(self.guard_env, **changes, MAIL_TOKEN_FILE=str(Path(self.tmp) / "bearer")).items()
               if v is not None}
        self.assertFalse({k for k in env if k.startswith(("APPROVAL_", "GOOGLE_"))})
        self.assertFalse({k for k in os.environ if "TRUST" in k})
        # Isolated interpreter: no inherited environment, user site or working-directory imports.
        process = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                                    "import sys,runpy;sys.path[:0]=sys.argv[1:];runpy.run_path(sys.argv[1]+'/guard_process.py')",
                                    str(tests), str(tests.parent)],
                                   env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        def stop():
            _, errors = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, errors[-2000:])

        self.addCleanup(stop)
        line = process.stdout.readline()
        if not line.strip().isdecimal():
            self.fail("Guard process did not start: " + process.stderr.read()[-2000:])
        self.env["MAIL_APPROVAL_GUARD_URL"] = f"http://127.0.0.1:{int(line)}"
        self.browser = create_app().test_client()
        url = self.env["MAIL_APPROVAL_GUARD_URL"] + "/api/"
        opener = build_opener(ProxyHandler({}))

        def call(route, **fields):
            request = Request(url + route, data=json.dumps(fields).encode(), method="POST", headers={
                "Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
            try:
                with opener.open(request, timeout=30) as response:
                    return response.status, json.load(response)
            except HTTPError as error:
                return error.code, json.load(error)

        return call

    def stored(self):
        state = Approvals.configured(azure=False)
        return state.store.read(state.key)["request"]

    def write(self, change):
        """A writer of the shared decision store, such as the owner site or anyone with data access to it."""
        state, _ = draft()
        state.store.update(state.owner_key, change, {})

    def attachment(self, guard):
        key = guard("read", message_id="a")[1]["attachments"][0]["attachment_id"]
        return guard("prepare_attachment", message_id="a", attachment_id=key)[1]

    def test_guard_pins_and_verifies_the_owner_passkey_itself(self):
        guard = self.start_guard(MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="false", MAIL_MAX_AGE_DAYS="0")
        self.assertFalse(self.trust.exists())
        self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
        self.assertNotEqual(local_site_token(), self.token)
        self.assertNotIn("MAIL_TOKEN_FILE", os.environ)
        self.assertEqual(guard("owner_enrollment")[0], 403)
        self.login()
        self.assertIn('action="/register"', self.get("/").text)
        self.assertTrue(self.trust.exists())
        self.enroll(self.key)
        state, cleared = draft()
        self.assertFalse(cleared)
        self.assertIsNone(state.store.read(state.key))
        self.assertEqual(guard("policy")[1]["max_age_days"], 0)
        self.assertFalse(guard("policy")[1]["exceptions"]["enabled"])
        self.assertFalse(guard("policy")[1]["attachment_originals"])
        guard = self.start_guard(MAIL_MAX_AGE_DAYS="90")
        self.login()
        self.assertIn('action="/review"', self.get("/").text)
        item = guard("prepare_exception", **REQUEST)[1]
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        record = self.stored()
        self.assertEqual(record["status"], "approved")
        self.assertEqual(set(record["assertion"]), {"id", "rawId", "type", "response"})
        self.assertEqual(set(record["assertion"]["response"]), {"clientDataJSON", "authenticatorData", "signature"})
        status, result = guard("exception_status", request_id=item["request_id"])
        self.assertEqual((status, result["status"], result["emails"][0]["body"]), (200, "completed", "Order 42"))
        self.assertEqual(guard("exception_status", request_id=item["request_id"]), (200, {"status": "consumed"}))

        item = self.attachment(guard)
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        status, result = guard("attachment_status", request_id=item["request_id"])
        self.assertEqual(base64.b64decode(result["attachment"]["content_base64"]), CSV)
        self.assertEqual(guard("attachment_status", request_id=item["request_id"]), (200, {"status": "consumed"}))

    def test_store_writer_cannot_enroll_or_replace_the_owner_passkey(self):
        guard = self.start_guard()
        self.login()
        intruder = TestKey()
        item = guard("prepare_exception", **REQUEST)[1]
        forged = dict(credential_id=encode(intruder.raw_id), public_key=encode(intruder.cose), sub="owner-sub")
        self.write(lambda state: dict(state, passkey=forged))
        self.assertEqual(self.form("/review", code=item["user_code"]).status_code, 403)
        self.assertEqual(self.stored()["status"], "pending")
        self.assertNotIn("assertion", self.stored())
        self.enroll(self.key)
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        self.assertEqual(guard("exception_status", request_id=item["request_id"])[1]["status"], "completed")

        # Neither party trusts a public key in shared storage, even on a new login.
        item = self.attachment(guard)
        self.write(lambda state: dict(state, passkey=forged))
        self.login()
        self.assertEqual(self.approve_on_site(item["user_code"], intruder).status_code, 403)
        self.assertEqual(guard("attachment_status", request_id=item["request_id"]), (200, {"status": "denied"}))
        self.assertNotIn("assertion", self.stored())

    def test_guard_rejects_issuance_it_did_not_sign(self):
        guard = self.start_guard()
        self.login()
        item = guard("prepare_exception", **REQUEST)[1]
        self.enroll(self.key)
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        self.assertEqual(guard("exception_status", request_id=item["request_id"])[1]["status"], "completed")
        item = guard("prepare_exception", **REQUEST)[1]
        # The writer publishes its own issuance key and reissues the request with a wider scope.
        state, _ = draft()
        other = Ed25519PrivateKey.generate()
        wider = dict(self.stored(), scope=dict(self.stored()["scope"], subject=""))
        wider["issuance"] = encode(other.sign(state._request_digest(wider).encode("ascii")))
        state.store.update(state.key, lambda data: dict(data, request=wider), {})
        self.write(lambda current: dict(current, issuer=encode(other.public_key().public_bytes_raw())))
        self.login()
        page = self.form("/review", code=item["user_code"])
        self.assertEqual(page.status_code, 403)
        self.assertNotIn("data-options=", page.text)
        self.assertNotIn("assertion", self.stored())

    def test_site_rejects_modified_issuance_before_requesting_a_passkey(self):
        guard = self.start_guard()
        self.login()
        item = guard("prepare_exception", **REQUEST)[1]
        self.enroll(self.key)
        original = self.stored()
        state = Approvals.configured(azure=False)
        for change in (dict(caller=digest(["local", "other"])), dict(expires=original["expires"] + 60),
                       dict(issuance=""), dict(scope=dict(original["scope"], subject="Other"))):
            with self.subTest(field=next(iter(change))):
                state.store.update(state.key, lambda data: dict(data, request=dict(original, **change)), {})
                page = self.form("/review", code=item["user_code"])
                self.assertEqual(page.status_code, 403)
                self.assertNotIn("data-options=", page.text)
                self.assertNotIn("nonce", self.stored())
                self.assertNotIn("assertion", self.stored())

    def test_guard_without_owner_settings_refuses_before_any_request(self):
        for missing in ("MAIL_APPROVAL_GOOGLE_CLIENT_ID", "MAIL_APPROVAL_OWNER_EMAIL", "MAIL_APPROVAL_TRUST_DB"):
            with self.subTest(missing):
                guard = self.start_guard(**{missing: None})
                self.assertEqual(guard("policy"), (503, {"error": "Policy unavailable."}))
                self.assertEqual(guard("prepare_exception", **REQUEST)[0], 503)
                self.assertEqual(guard("exception_status", request_id="x" * 32)[0], 503)
                self.assertEqual(guard("prepare_attachment", message_id="a", attachment_id="example")[0], 503)
                self.assertEqual(guard("attachment_status", request_id="x" * 32)[0], 503)
                self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
                self.assertFalse(self.trust.exists())
        guard = self.start_guard(MAIL_APPROVAL_TRUST_DB=self.env["MAIL_APPROVAL_DB"])
        self.assertEqual(guard("policy"), (503, {"error": "Policy unavailable."}))
        self.assertEqual(guard("prepare_exception", **REQUEST)[0], 503)
        self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
