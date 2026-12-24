"""MCP stdio, loopback HTTP on both service boundaries and the Kit's actual owner forms."""

import asyncio
import html
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from kit import create_app
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from waitress import create_server

import local_server
from approval_kit.proof import encode, fetch
from authenticator import GOOGLE, TestKey, sha
from guard.model import Attachment, Message
from guard.service import Guard, Policy
from test_documents import CSV, parsed
from test_exceptions import ORIGIN, REQUEST, fixture, google, post, registry, settings


def options(response):
    return json.loads(html.unescape(re.search("data-options='([^']+)'", response.text)[1]))


class Owner(unittest.TestCase):
    def serve(self, app):
        server = create_server(app, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, timeout=5)
        self.addCleanup(server.close)
        self.addCleanup(server.task_dispatcher.shutdown)
        return f"http://127.0.0.1:{server.effective_port}"

    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.key = TestKey()
        env = settings(self.tmp)
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        self.env = self.enterContext(patch.dict(os.environ, env, clear=True))
        self.enterContext(google())
        self.provider = fixture()
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(self.provider, Policy.from_env())))
        token = secrets.token_urlsafe()
        self.path = Path(self.tmp) / "bearer"
        self.path.write_text(token, encoding="ascii")
        self.url = self.serve(local_server.application(token.encode()))
        config = registry(Path(env["MAIL_APPROVAL_API_TOKEN_FILE"]).read_text("ascii"),
                          Path(env["MAIL_APPROVAL_SITE_TOKEN_FILE"]).read_text("ascii"))
        self.endpoint = self.url + "/api/owner_enrollment"
        self.diagnostic_ids = []
        config["apps"]["mail-guard"]["enrollment_url"] = self.endpoint
        with patch.dict(self.env, KIT_DB=str(Path(self.tmp) / "kit.sqlite"), KIT_ORIGIN=ORIGIN,
                        KIT_GOOGLE_CLIENT_ID=GOOGLE.client, KIT_GOOGLE_CLIENT_SECRET=secrets.token_urlsafe(),
                        KIT_CONFIG=json.dumps(config)):
            app = create_app()
        self.env["MAIL_APPROVAL_BASE_URL"] = self.serve(app)
        self.browser = app.test_client()

    def form(self, path, **data):
        return self.browser.post(path, base_url=ORIGIN, headers={"Origin": ORIGIN}, data=dict(data, csrf=self.csrf))

    def callback(self, start, **claims):
        self.assertEqual(start.status_code, 303)
        query = parse_qs(urlsplit(start.location).query)
        self.assertEqual(query["scope"], ["openid email"])
        self.assertEqual(query["redirect_uri"], [ORIGIN + "/callback"])
        self.assertEqual(query["code_challenge_method"], ["S256"])

        def exchange(url, *, data, headers=None):
            if url == self.endpoint:
                self.diagnostic_ids.append(headers.get("X-Approval-Diagnostic-Id"))
                return fetch(url, data=data, headers=headers)
            self.assertEqual(url, "https://oauth2.googleapis.com/token")
            form = parse_qs(data.decode())
            self.assertEqual(encode(sha(form["code_verifier"][0].encode())), query["code_challenge"][0])
            return {"id_token": GOOGLE.token(query["nonce"][0], **claims)}

        with patch("kit.oidc.fetch", side_effect=exchange):
            result = self.browser.get("/callback?code=sample&state=" + query["state"][0], base_url=ORIGIN)
        self.assertEqual(result.headers["Referrer-Policy"], "no-referrer")
        return result

    def page(self, result):
        self.assertEqual(result.status_code, 303)
        page = self.browser.get("/", base_url=ORIGIN)
        self.csrf = re.search('name="csrf" value="([^"]+)"', page.text)[1]
        return page

    def enroll(self):
        page = self.page(self.callback(self.browser.get("/login", base_url=ORIGIN)))
        config = options(page)
        self.assertEqual(config["authenticatorSelection"]["userVerification"], "required")
        response = self.key.response(config["challenge"], enroll=True)
        ready = self.page(self.callback(self.form("/register", credential=response)))
        self.assertIn('action="/review"', ready.text)

    def test_wrong_sign_in_cannot_start_enrollment(self):
        result = self.callback(self.browser.get("/login", base_url=ORIGIN), email="another@example.org")
        self.assertEqual(result.status_code, 403)
        self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())
        self.assertFalse(self.provider.calls)

    def test_enroll_before_enabling_history_then_reject_no_uv_and_deny(self):
        with patch.dict(self.env, MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false"), \
                patch("approval_kit.client.fetch") as outbound, self.assertLogs("guard.approval") as logs:
            del self.env["MAIL_APPROVAL_API_TOKEN_FILE"]
            self.enroll()
            outbound.assert_not_called()
        events = [json.loads(record.getMessage()) for record in logs.records]
        self.assertEqual([e["diagnostic_id"] for e in events], self.diagnostic_ids)
        self.assertEqual([(e["stage"], e["outcome"]) for e in events],
                         [("login_sync", "challenge"), ("register_sync", "confirmed")])
        status, request = post("prepare_exception", **REQUEST)
        self.assertEqual(status, 200)
        config = options(self.form("/review", code=request["user_code"]))
        self.assertEqual(config["userVerification"], "required")
        challenge = config["challenge"]
        invalid = self.key.response(challenge, uv=False)
        self.assertEqual(self.form("/approve", challenge=challenge, credential=invalid).status_code, 403)
        self.assertEqual(self.form("/deny", challenge=challenge).status_code, 200)
        self.assertEqual(post("exception_status", request_id=request["request_id"]), (200, {"status": "denied"}))
        self.assertFalse(self.provider.calls)

    def test_stdio_file_preview_and_one_verified_original(self):
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false",
                        MAIL_ATTACHMENT_PREVIEWS="true", MAIL_ATTACHMENT_ORIGINALS="true")
        self.provider.messages["a"] = Message("a", "Receipt", "desk@example.org", attachments=[
            Attachment("bill.csv", "text/csv", b"other,total\npaper,10"), Attachment("bill.csv", "text/csv", CSV)])
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        downloads = Path(self.tmp) / "sandbox"
        downloads.mkdir()

        async def exercise():
            params = StdioServerParameters(command=sys.executable,
                args=[str(Path(__file__).resolve().parents[1] / "mail_reader.py")],
                env={"MAIL_GUARD_URL": self.url, "MAIL_TOKEN_FILE": str(self.path),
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
                self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())
                request = await call("prepare_attachment", **args)
                key = dict(request_id=request["request_id"])
                self.assertEqual(await call("attachment_status", **key), dict(status="pending"))
                self.assertEqual(list(downloads.iterdir()), [])
                self.enroll()
                page = self.form("/review", code=request["user_code"])
                for value in ("one unredacted original file", "Attachment number", "bill.csv", "Receipt",
                              "desk@example.org", "text/csv", str(len(CSV)), sha(CSV).hex(), "UTC"):
                    self.assertIn(value, page.text)
                self.assertNotIn("Čaj", page.text)
                challenge = options(page)["challenge"]
                self.assertEqual(self.form("/approve", challenge=challenge,
                                           credential=self.key.response(challenge)).status_code, 200)
                with patch("time.time", return_value=time.time() + request["interval"]):
                    result = await call("attachment_status", **key)
                self.assertEqual(result["status"], "completed")
                saved, = downloads.iterdir()
                self.assertEqual(Path(result["path"]), saved)
                self.assertEqual(saved.suffix, ".bin")
                self.assertEqual(saved.read_bytes(), CSV)
                self.assertEqual(await call("attachment_status", **key), dict(status="consumed"))
        asyncio.run(asyncio.wait_for(exercise(), timeout=30))

    def test_stdio_http_owner_and_single_retrieval(self):
        self.env.update(MAIL_MAX_RESULTS="7", MAIL_MAX_CHARS="5000")

        async def exercise():
            params = StdioServerParameters(
                command=sys.executable, args=[str(Path(__file__).resolve().parents[1] / "mail_reader.py")],
                env={"MAIL_GUARD_URL": self.url, "MAIL_TOKEN_FILE": str(self.path)},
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
                self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())

                async def call(name, args):
                    result = await session.call_tool(name, args)
                    self.assertFalse(result.is_error, str(result.content))
                    return json.loads(result.content[0].text)

                item = await call("mail_prepare_exception", {**REQUEST, "max_results": 1})
                key = dict(request_id=item["request_id"])
                self.assertEqual(await call("mail_exception_status", key), {"status": "pending"})
                self.assertFalse(self.provider.calls)
                self.enroll()
                page = self.form("/review", code=item["user_code"])
                for field in ("start_date", "end_date", "subject"):
                    self.assertIn(REQUEST[field], page.text)
                challenge = options(page)["challenge"]
                self.assertFalse(self.provider.calls)
                signed = self.key.response(challenge)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=signed).status_code, 200)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=signed).status_code, 403)
                self.assertFalse(self.provider.calls)
                with patch("time.time", return_value=time.time() + item["interval"]):
                    result = await call("mail_exception_status", key)
                self.assertEqual(result["emails"][0]["body"], "Order 42")
                self.assertEqual(await call("mail_exception_status", key), {"status": "consumed"})
                self.assertEqual(len(self.provider.calls), 1)

        asyncio.run(asyncio.wait_for(exercise(), timeout=30))
