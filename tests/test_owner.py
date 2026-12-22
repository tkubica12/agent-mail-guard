"""Synthetic Google issuer and software authenticator; real signature and policy checks."""

import asyncio
import base64
import html
import io
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import azure.functions as func
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from waitress import create_server
from webauthn.helpers import bytes_to_base64url as encode

import local_server
from approval_site import create_app
from authenticator import ISSUER, TestKey, sha
from guard.approval import Approvals, NotConfigured, digest
from guard.model import Attachment, Message
from guard.service import Guard, Policy
from test_documents import CSV, parsed
from test_exceptions import ORIGIN, REQUEST, fixture, post, settings


def options(response):
    return json.loads(html.unescape(re.search("data-options='([^']+)'", response.text)[1]))


class Site(unittest.TestCase):
    """Browser helpers for the owner site with a synthetic Google issuer."""

    @classmethod
    def setUpClass(cls):
        cls.issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def get(self, path):
        return self.browser.get(path, base_url=ORIGIN)

    def form(self, path, *, origin=ORIGIN, **data):
        if "csrf" not in data:
            data["csrf"] = self.csrf
        return self.browser.post(path, base_url=ORIGIN, headers={"Origin": origin}, data=data)

    def login(self, **overrides):
        login = self.get("/login")
        self.assertEqual(login.status_code, 302)
        query = parse_qs(urlsplit(login.location).query)
        self.assertEqual(query["scope"], ["openid"])
        self.assertEqual(query["redirect_uri"], [ORIGIN + "/callback"])
        self.assertNotIn(self.env["GOOGLE_CLIENT_SECRET"], login.location)
        now = int(time.time())
        claims = dict(iss="https://accounts.google.com", aud="sample", sub="owner", nonce=query["nonce"][0],
                      exp=now + 120, iat=now)
        claims.update(overrides)
        token = jwt.encode(claims, self.issuer, algorithm="RS256", headers={"kid": "test"})

        def exchange(req, timeout):
            form = parse_qs(req.data.decode())
            self.assertEqual(encode(sha(form["code_verifier"][0].encode())), query["code_challenge"][0])
            return io.BytesIO(json.dumps(dict(id_token=token, access_token="not-for-client")).encode())

        with patch("approval_site.oidc.open_request", side_effect=exchange), \
                patch.object(jwt.PyJWKClient, "get_signing_key_from_jwt",
                             return_value=SimpleNamespace(key=self.issuer.public_key())):
            result = self.get("/callback?code=sample&state=" + query["state"][0])
        self.assertNotIn("not-for-client", str(result.headers) + result.text)
        if result.status_code == 303:
            self.csrf = re.search('name="csrf" value="([^"]+)"', self.get("/").text)[1]
        return result

    def approve_on_site(self, user_code, key):
        challenge = options(self.form("/review", code=user_code))["challenge"]
        return self.form("/approve", challenge=challenge, credential=key.response(challenge))


def web_settings(key):
    return dict(GOOGLE_OWNER_SUB="owner", GOOGLE_CLIENT_ID="sample", GOOGLE_CLIENT_SECRET=secrets.token_urlsafe(),
                APPROVAL_ISSUER_PUBLIC_KEY=encode(ISSUER.public_key().public_bytes_raw()),
                APPROVAL_SESSION_KEY=secrets.token_urlsafe(), APPROVAL_CREDENTIAL_ID=encode(key.raw_id),
                APPROVAL_PUBLIC_KEY=encode(key.cose))


class Owner(Site):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.key = TestKey()
        env = settings(self.tmp)
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        self.env = self.enterContext(patch.dict(os.environ, env, clear=True))
        self.env.update(web_settings(self.key), **self.key.guard_settings())
        self.app = create_app()
        self.browser = self.app.test_client()
        self.provider = fixture()
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(self.provider, Policy.from_env())))

    def review(self):
        item = post("prepare_exception", **REQUEST)[1]
        page = self.form("/review", code=item["user_code"])
        self.assertEqual(page.status_code, 200)
        self.assertIn("2023-05-01 – 2023-05-11", page.text)
        self.assertIn("UTC", page.text)
        self.assertIn("Pobyt", page.text)
        self.assertIn("Bez příloh", page.text)
        self.assertNotIn(item["request_id"], page.text)
        self.assertEqual(options(page)["userVerification"], "required")
        return options(page)["challenge"], dict(request_id=item["request_id"])

    def test_site_and_identity_boundaries(self):
        self.assertEqual(self.browser.get("/", base_url="https://other.example.org").status_code, 403)
        self.assertEqual(self.browser.get("/", base_url="http://owner.example.org").status_code, 403)
        self.assertEqual(self.form("/review", csrf="x", code="ABCD2345").status_code, 403)
        self.assertEqual(self.get("/api/read").status_code, 404)
        self.assertEqual(self.get("/callback?state=unknown&code=sample").status_code, 403)
        self.assertEqual(self.login(sub="other").status_code, 403)
        self.assertEqual(self.login(nonce="other").status_code, 403)
        self.assertEqual(self.login(azp="other").status_code, 403)
        for claims in (dict(aud="other"), dict(iss="https://other.example.org"), dict(exp=1)):
            self.assertEqual(self.login(**claims).status_code, 403)
        self.assertEqual(self.login().status_code, 303)
        page = self.get("/?lang=en")
        self.assertIn("Enter the request code", page.text)
        self.assertIn("frame-ancestors 'none'", page.headers["Content-Security-Policy"])
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        for flag in ("Secure", "HttpOnly", "SameSite=Lax", "__Host-approval"):
            self.assertIn(flag, page.headers["Set-Cookie"])
        self.assertEqual(self.form("/review", csrf="bad").status_code, 403)
        self.assertEqual(self.form("/review", origin="https://other.example.org").status_code, 403)
        with patch("guard.approval.Approvals.review", side_effect=OSError("private")), self.assertLogs(level="ERROR") as logs:
            result = self.form("/review", code="ABCD2345")
        self.assertEqual(result.status_code, 503)
        for sensitive in ("private", self.csrf, "ABCD2345"):
            self.assertNotIn(sensitive, str(logs.output) + result.text)
        self.assertEqual(self.form("/setup").status_code, 404)
        self.assertEqual(self.form("/register").status_code, 404)
        self.assertEqual(self.form("/logout").status_code, 303)
        self.assertEqual(self.form("/review", code="ABCD2345").status_code, 403)

    def test_enroll_only_out_of_band_no_runtime_replacement(self):
        secret = secrets.token_urlsafe()
        self.env["APPROVAL_BOOTSTRAP_SHA256"] = sha(secret.encode()).hex()
        self.assertRaises(ValueError, create_app)
        del self.env["APPROVAL_CREDENTIAL_ID"], self.env["APPROVAL_PUBLIC_KEY"]
        self.browser = create_app().test_client()
        self.login()
        for path in ("/review", "/approve", "/deny"):
            self.assertEqual(self.form(path).status_code, 404)
        self.assertEqual(self.form("/setup", secret="incorrect").status_code, 403)
        challenge = options(self.form("/setup", secret=secret))["challenge"]
        result = self.form("/register", credential=self.key.response(challenge, enroll=True, uv=False))
        self.assertEqual(result.status_code, 403)
        oversized = TestKey()
        oversized.raw_id = bytes(1024)  # beyond the WebAuthn maximum the guard can pin
        challenge = options(self.form("/setup", secret=secret))["challenge"]
        self.assertEqual(self.form("/register", credential=oversized.response(challenge, enroll=True)).status_code, 403)
        challenge = options(self.form("/setup", secret=secret))["challenge"]
        result = self.form("/register", credential=self.key.response(challenge, enroll=True))
        self.assertEqual(result.status_code, 200)
        self.assertIn(encode(self.key.raw_id), result.text)
        self.assertIn(encode(self.key.cose), result.text)
        self.assertEqual(self.form("/approve").status_code, 404)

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

    def test_functions_wsgi(self):
        adapter = func.WsgiMiddleware(self.app.wsgi_app)
        for path in ("/", "/static/passkey.js", "/static/owner.css"):
            response = adapter.handle(func.HttpRequest(method="GET", url=ORIGIN + path, body=b"", headers={}))
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.get_body())

    def test_file_review_rejects_missing_user_verification_and_denial(self):
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="true")
        self.provider.messages["a"] = Message("a", "Receipt", attachments=[Attachment("bill.csv", "text/csv", CSV)])
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        self.login()
        key = post("read", message_id="a")[1]["attachments"][0]["attachment_id"]
        for deny in (True, False):
            request = post("prepare_attachment", message_id="a", attachment_id=key)[1]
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

    They share only the decision store. The guard is a real local server process.
    """

    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.key = TestKey()
        shared = dict(MAIL_APPROVAL_DB=str(Path(self.tmp) / "approval.sqlite"), MAIL_APPROVAL_ORIGIN=ORIGIN,
                      MAIL_MAILBOX_ID="sample")
        if "SYSTEMROOT" in os.environ:
            shared["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        # This process becomes the owner site only. It never sees guard settings.
        self.env = self.enterContext(patch.dict(os.environ, dict(shared, **web_settings(self.key)), clear=True))
        self.browser = create_app().test_client()
        self.guard_env = dict(shared, MAIL_BACKEND="imap", MAIL_MAX_AGE_DAYS="60", MAIL_EXCEPTIONS="true",
                              MAIL_APPROVAL_ISSUER_PRIVATE_KEY=encode(ISSUER.private_bytes_raw()),
                              MAIL_ATTACHMENT_ORIGINALS="true")
        self.token = secrets.token_urlsafe()
        (Path(self.tmp) / "bearer").write_text(self.token, encoding="ascii")

    def start_guard(self, **settings):
        tests = Path(__file__).resolve().parent
        env = dict(self.guard_env, **settings, MAIL_TOKEN_FILE=str(Path(self.tmp) / "bearer"))
        self.assertFalse({k for k in env if k.startswith(("APPROVAL_", "GOOGLE_"))})
        self.assertNotIn("MAIL_APPROVAL_CREDENTIAL_ID", os.environ)
        self.assertNotIn("MAIL_APPROVAL_ISSUER_PRIVATE_KEY", os.environ)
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
        url = f"http://127.0.0.1:{int(line)}/api/"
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
        with closing(sqlite3.connect(self.env["MAIL_APPROVAL_DB"])) as db:
            (state,), = db.execute("SELECT counters FROM quotas").fetchall()
        return json.loads(state)["request"]

    def test_guard_verifies_web_approvals_with_its_own_pinned_key(self):
        guard = self.start_guard(**self.key.guard_settings())
        self.login()
        item = guard("prepare_exception", **REQUEST)[1]
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        record = self.stored()
        self.assertEqual(record["status"], "approved")
        self.assertEqual(set(record["assertion"]), {"id", "rawId", "type", "response"})
        self.assertEqual(set(record["assertion"]["response"]), {"clientDataJSON", "authenticatorData", "signature"})
        status, result = guard("exception_status", request_id=item["request_id"])
        self.assertEqual((status, result["status"], result["emails"][0]["body"]), (200, "completed", "Order 42"))
        self.assertEqual(guard("exception_status", request_id=item["request_id"]), (200, {"status": "consumed"}))

        attachment = guard("read", message_id="a")[1]["attachments"][0]["attachment_id"]
        item = guard("prepare_attachment", message_id="a", attachment_id=attachment)[1]
        self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
        status, result = guard("attachment_status", request_id=item["request_id"])
        self.assertEqual(base64.b64decode(result["attachment"]["content_base64"]), CSV)
        self.assertEqual(guard("attachment_status", request_id=item["request_id"]), (200, {"status": "consumed"}))

    def test_web_approval_with_a_key_the_guard_did_not_pin_grants_nothing(self):
        guard = self.start_guard(**TestKey().guard_settings())
        self.login()
        for route, prepare in (("exception_status", ("prepare_exception", REQUEST)),
                               ("attachment_status", ("prepare_attachment", None))):
            if prepare[1] is None:
                attachment = guard("read", message_id="a")[1]["attachments"][0]["attachment_id"]
                prepare = (prepare[0], dict(message_id="a", attachment_id=attachment))
            item = guard(prepare[0], **prepare[1])[1]
            self.assertEqual(self.approve_on_site(item["user_code"], self.key).status_code, 200)
            self.assertEqual(self.stored()["status"], "approved")
            self.assertEqual(guard(route, request_id=item["request_id"]), (200, {"status": "denied"}))
            self.assertNotIn("assertion", self.stored())

    def test_site_rejects_modified_issuance_before_requesting_a_passkey(self):
        guard = self.start_guard(**self.key.guard_settings())
        self.login()
        item = guard("prepare_exception", **REQUEST)[1]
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

    def test_issuance_keys_are_required_and_must_match(self):
        with patch.dict(self.env, APPROVAL_ISSUER_PUBLIC_KEY=""):
            self.assertRaises(NotConfigured, create_app)
        wrong = Ed25519PrivateKey.generate().public_key()
        with patch.dict(self.env, APPROVAL_ISSUER_PUBLIC_KEY=encode(wrong.public_bytes_raw())):
            self.browser = create_app().test_client()
        self.login()
        guard = self.start_guard(**self.key.guard_settings())
        item = guard("prepare_exception", **REQUEST)[1]
        self.assertEqual(self.form("/review", code=item["user_code"]).status_code, 403)
        self.assertEqual(self.stored()["status"], "pending")

    def test_guard_without_pinned_key_refuses_before_any_request(self):
        guard = self.start_guard()
        self.assertEqual(guard("policy"), (503, {"error": "Policy unavailable."}))
        self.assertEqual(guard("prepare_exception", **REQUEST)[0], 503)
        self.assertEqual(guard("exception_status", request_id="x" * 32)[0], 503)
        self.assertEqual(guard("prepare_attachment", message_id="a", attachment_id="example")[0], 503)
        self.assertEqual(guard("attachment_status", request_id="x" * 32)[0], 503)
        self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
