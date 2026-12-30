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
from contextlib import asynccontextmanager
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from flask import request
from kit import create_app
from kit.store import State
from waitress import create_server

import local_server
from approval_kit import SlowDown
from approval_kit.client import EVALUATE, REQUESTS
from approval_kit.proof import encode, fetch
from tests.authenticator import GOOGLE, TestKey, sha
from guard import poll
from guard.approval import client
from guard.model import Attachment, Message
from guard.quota import configured_quota
from guard.service import Guard, Policy
from tests.test_documents import CSV, parsed
from tests.test_exceptions import ORIGIN, REQUEST, fixture, google, post, registry, settings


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
        self.enterContext(patch("guard.http.configured", side_effect=lambda **_: Guard(self.provider, Policy.from_env())))
        token = secrets.token_urlsafe()
        self.path = Path(self.tmp) / "bearer"
        self.path.write_text(token, encoding="ascii")
        self.url = self.serve(local_server.application(token.encode()))
        self.config = registry(Path(env["MAIL_APPROVAL_API_TOKEN_FILE"]).read_text("ascii"),
                               Path(env["MAIL_APPROVAL_SITE_TOKEN_FILE"]).read_text("ascii"))
        self.endpoint = self.url + "/api/owner_enrollment"
        self.diagnostic_ids = []
        self.config["apps"]["mail-guard"]["enrollment_url"] = self.endpoint

    def start_kit(self, **settings):
        with patch.dict(self.env, KIT_DB=str(Path(self.tmp) / "kit.sqlite"), KIT_ORIGIN=ORIGIN,
                        KIT_GOOGLE_CLIENT_ID=GOOGLE.client, KIT_GOOGLE_CLIENT_SECRET=secrets.token_urlsafe(),
                        KIT_CONFIG=json.dumps(self.config), **settings):
            app = create_app()
        self.env["MAIL_APPROVAL_BASE_URL"] = self.serve(app)
        self.addCleanup(poll.close_idle)
        self.browser = app.test_client()

    def form(self, path, **data):
        return self.browser.post(path, base_url=ORIGIN, headers={"Origin": ORIGIN}, data=dict(data, csrf=self.csrf))

    def call(self, operation, **args):
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + self.path.read_text("ascii")}
        return fetch(self.url + "/api/" + operation, data=json.dumps(args).encode(), headers=headers)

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
        self.start_kit()
        result = self.callback(self.browser.get("/login", base_url=ORIGIN), email="another@example.org")
        self.assertEqual(result.status_code, 403)
        self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())
        self.assertFalse(self.provider.calls)

    def test_enroll_before_enabling_history_then_reject_no_uv_and_deny(self):
        self.start_kit()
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

    @unittest.skipUnless(hasattr(State, "request"), "Read-only polling requires Kit v0.2.1")
    def test_http_pending_polls_read_only_on_kit_and_charge_no_messages(self):
        self.start_kit()
        item = self.call("prepare_exception", **REQUEST)
        key = dict(request_id=item["request_id"])
        pending = {"status": "pending"}
        budget = 2 * len(json.dumps(pending).encode())
        self.env.update(MAIL_DAILY_OPERATIONS="2", MAIL_DAILY_BYTES=str(budget), MAIL_DAILY_MESSAGES="1",
                        MAIL_QUOTA_DB=str(Path(self.tmp) / "quota"))
        state = self.browser.application.extensions["approval_state"]
        with patch.object(state, "request", wraps=state.request) as lookups, \
                patch.object(state.store, "update", wraps=state.store.update) as writes, \
                patch("time.time", return_value=time.time()) as clock, \
                patch("approval_kit.client.fetch") as sdk_post, self.assertLogs("guard.approval") as logs:
            for _ in range(2):
                self.assertEqual(self.call("exception_status", **key), pending)
                clock.return_value += item["interval"]
            self.assertRaises(SlowDown, self.call, "exception_status", **key)
        sdk_post.assert_not_called()
        writes.assert_not_called()
        self.assertFalse(self.provider.calls)
        quota = configured_quota(None)
        self.assertEqual(quota.store.read(quota.key), dict(operations=2, bytes=budget, messages=0))
        events = [json.loads(record.getMessage()) for record in logs.records]
        self.assertEqual([(e["http_status"], e["kit_http_status"], e["outcome"], e["attempts"], e["reused"])
                          for e in events], [(200, 200, "pending", 1, False), (200, 200, "pending", 1, True),
                                             (429, None, "limited", 0, None)])
        self.assertEqual([c.args[0] for c in lookups.call_args_list], [item["request_id"]] * 2)
        for value in (item["request_id"], item["user_code"], REQUEST["reason"], self.path.read_text("ascii")):
            self.assertNotIn(value, str(logs.output))

    @unittest.skipUnless(find_spec("kit.push"), "Web Push requires Approval Kit v0.2.0")
    def test_http_history_one_notification_requires_comparison_and_fresh_user_verification(self):
        send = self.enterContext(patch("kit.push.Push.send", autospec=True, return_value=201))
        signing = ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value
        self.start_kit(KIT_VAPID_PRIVATE_KEY=encode(signing.to_bytes(32, "big")),
                       KIT_VAPID_SUBJECT="mailto:notify@example.org", KIT_PUSH_ORIGINS="https://fcm.googleapis.com")
        self.enroll()
        device = ec.generate_private_key(ec.SECP256R1()).public_key()
        subscription = dict(endpoint="https://fcm.googleapis.com/fcm/send/" + secrets.token_urlsafe(),
                            keys=dict(auth=secrets.token_urlsafe(16),
                                      p256dh=encode(device.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))))
        pair = self.form("/push/pair", subscription=json.dumps(subscription))
        self.page(self.form("/push/confirm", credential=self.key.response(options(pair)["challenge"])))
        send.assert_not_called()

        item = self.call("prepare_exception", **REQUEST)
        key = dict(request_id=item["request_id"])
        self.assertEqual(self.call("exception_status", **key), {"status": "pending"})
        send.assert_called_once()
        _, target, link, _, _ = send.call_args.args
        self.assertEqual(target, subscription)
        for value in (item["user_code"], item["request_id"], REQUEST["reason"]):
            self.assertNotIn(value, link)
        self.form("/logout")
        start = self.browser.post("/open", base_url=ORIGIN, headers={"Origin": ORIGIN}, data={"link": link})
        page = self.page(self.callback(start))
        for text in (item["user_code"], "temporary read-only search session in older mail", REQUEST["reason"],
                     REQUEST["start_date"], REQUEST["end_date"], 'name="match"'):
            self.assertIn(text, page.text)
        self.assertNotIn("Order 42", page.text)
        self.assertEqual(self.form("/open", link=link).status_code, 403)
        clock = self.enterContext(patch("time.time", return_value=time.time() + item["interval"]))
        self.assertEqual(self.call("exception_status", **key), {"status": "pending"})
        config = options(page)
        self.assertEqual(config["userVerification"], "required")
        challenge = config["challenge"]
        signed = dict(challenge=challenge, credential=self.key.response(challenge))
        self.assertEqual(self.form("/approve", **signed).status_code, 403)
        no_uv = self.key.response(challenge, uv=False)
        self.assertEqual(self.form("/approve", match="yes", challenge=challenge, credential=no_uv).status_code, 403)
        self.assertEqual(self.form("/approve", match="yes", **signed).status_code, 200)
        self.assertEqual(self.form("/approve", match="yes", **signed).status_code, 403)
        self.assertFalse(self.provider.calls)
        clock.return_value += item["interval"]
        result = self.call("exception_status", **key)
        self.assertEqual(result["status"], "approved")
        grant = result["grant"]
        self.assertEqual((grant["remaining_searches"], grant["remaining_reads"], grant["remaining_previews"]),
                         (REQUEST["max_searches"], REQUEST["max_reads"], REQUEST["max_previews"]))
        self.assertEqual(self.call("exception_status", **key), {"status": "consumed"})
        self.assertFalse(self.provider.calls)
        found = self.call("exception_search", grant_id=grant["grant_id"], query="Pobyt")
        self.assertEqual((found["count"], found["grant"]["remaining_searches"]), (1, REQUEST["max_searches"] - 1))
        self.assertNotIn("body", found["emails"][0])
        read = self.call("exception_read", grant_id=grant["grant_id"], message_id=found["emails"][0]["id"])
        self.assertEqual((read["body"], read["grant"]["remaining_reads"]), ("Order 42", REQUEST["max_reads"] - 1))
        self.assertEqual(self.call("revoke_exception", grant_id=grant["grant_id"])["revoked"], 1)
        self.assertEqual(len(self.provider.calls), 2)
        send.assert_called_once()

    @asynccontextmanager
    async def stdio(self, **env):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        params = StdioServerParameters(
            command=sys.executable, args=[str(Path(__file__).resolve().parents[1] / "mail_reader.py")],
            env={"MAIL_GUARD_URL": self.url, "MAIL_TOKEN_FILE": str(self.path), **env},
        )
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            yield session

    def test_unavailable_poll_stops_stdio_without_preparing_again(self):
        self.start_kit()
        release = threading.Event()
        calls = []

        @self.browser.application.before_request
        def hold_poll():
            calls.append((request.method, request.path))
            if request.path.startswith(REQUESTS + "/"):
                release.wait(3)

        item = self.call("prepare_exception", **REQUEST)
        path = REQUESTS + "/" + item["request_id"]
        calls.clear()

        async def exercise():
            async with self.stdio() as session:
                return await session.call_tool("mail_exception_status", {"request_id": item["request_id"]})

        try:
            with patch.multiple(poll, ATTEMPT=0.4, BUDGET=1.3):
                result = asyncio.run(asyncio.wait_for(exercise(), timeout=30))
        finally:
            release.set()
        self.assertTrue(result.is_error)
        self.assertIn("approval_poll_unavailable:", result.content[0].text)
        self.assertIn("Safe automatic retries were exhausted", result.content[0].text)
        self.assertIn("Do not prepare again.", result.content[0].text)
        self.assertEqual(calls, [("GET", path)] * 9)
        self.assertFalse(self.provider.calls)

    def test_stdio_recovers_after_transient_poll_unavailable(self):
        self.start_kit()
        release = threading.Event()
        calls = []

        @self.browser.application.before_request
        def hold_first_poll():
            calls.append((request.method, request.path))
            if request.path.startswith(REQUESTS + "/") and len(calls) <= 3:
                release.wait(3)

        item = self.call("prepare_exception", **REQUEST)
        path = REQUESTS + "/" + item["request_id"]
        calls.clear()

        async def exercise():
            async with self.stdio() as session:
                return await session.call_tool("mail_exception_status", {"request_id": item["request_id"]})

        try:
            with patch.multiple(poll, ATTEMPT=0.3, BUDGET=1.0):
                result = asyncio.run(asyncio.wait_for(exercise(), timeout=20))
        finally:
            release.set()
        self.assertFalse(result.is_error, str(result.content))
        self.assertEqual(json.loads(result.content[0].text), {"status": "pending"})
        self.assertEqual(calls, [("GET", path)] * 4)
        self.assertFalse(self.provider.calls)

    def test_lost_final_decision_stops_stdio_without_consumption_or_another_post(self):
        self.start_kit()
        self.enterContext(patch.object(poll, "ATTEMPT", 2))
        decided, release = threading.Event(), threading.Event()
        exchanges = []

        @self.browser.application.after_request
        def hold_decision(response):
            if request.path.startswith(REQUESTS + "/"):
                exchanges.append(("GET", request.environ["REMOTE_PORT"]))
            elif request.path == EVALUATE and response.json.get("decision") is True:
                exchanges.append(("POST", request.environ["REMOTE_PORT"]))
                decided.set()
                release.wait(10)
            return response

        self.enroll()
        item = self.call("prepare_exception", **REQUEST)
        key = dict(request_id=item["request_id"])
        challenge = options(self.form("/review", code=item["user_code"]))["challenge"]
        self.assertEqual(self.form("/approve", challenge=challenge, credential=self.key.response(challenge)).status_code, 200)
        api = client(azure=False)
        snapshot = api.trust.store.read(api.key)["evaluation"]

        async def exercise():
            async with self.stdio() as session:
                pending = asyncio.create_task(session.call_tool("mail_exception_status", key))
                try:
                    self.assertTrue(await asyncio.to_thread(decided.wait, 5))
                    self.assertRaises(SlowDown, self.call, "exception_status", **key)
                    return await pending
                finally:
                    release.set()

        with self.assertLogs("guard.approval") as logs:
            result = asyncio.run(asyncio.wait_for(exercise(), timeout=30))
        self.assertTrue(result.is_error)
        self.assertIn("approval_reevaluation_unavailable:", result.content[0].text)
        self.assertIn("Stop polling. Do not retry automatically or prepare again.", result.content[0].text)
        lookup, evaluation = exchanges
        self.assertEqual((lookup[0], evaluation[0]), ("GET", "POST"))
        self.assertEqual(lookup[1], evaluation[1])
        events = [json.loads(record.getMessage()) for record in logs.records]
        self.assertCountEqual([e["http_status"] for e in events], [429, 503])
        timeout, = [e for e in events if e["http_status"] == 503]
        self.assertEqual((timeout["stage"], timeout["outcome"], timeout["kit_http_status"]), ("reevaluate", "timeout", None))
        self.assertEqual((timeout["reevaluate_phase"], timeout["reevaluate_reused"]), ("headers", True))
        for value in (item["request_id"], item["user_code"], REQUEST["reason"], self.path.read_text("ascii")):
            self.assertNotIn(value, str((logs.output, result.content)))
        self.assertEqual(api.trust.store.read(api.key)["evaluation"], snapshot)
        self.assertFalse(self.provider.calls)

    def test_stdio_file_preview_and_one_verified_original(self):
        self.start_kit()
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false",
                        MAIL_ATTACHMENT_PREVIEWS="true", MAIL_ATTACHMENT_ORIGINALS="true")
        self.provider.messages["a"] = Message("a", "Receipt", "desk@example.org", attachments=[
            Attachment("bill.csv", "text/csv", b"other,total\npaper,10"), Attachment("bill.csv", "text/csv", CSV)])
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        downloads = Path(self.tmp) / "sandbox"
        downloads.mkdir()

        async def exercise():
            async with self.stdio(MAIL_GUARD_DOWNLOAD_DIR=str(downloads)) as session:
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

    def test_stdio_http_owner_archive_session_lifecycle(self):
        self.start_kit()
        self.env.update(MAIL_MAX_RESULTS="7", MAIL_MAX_CHARS="5000", MAIL_ATTACHMENT_PREVIEWS="true")
        self.provider.messages["old"] = Message(
            "old", "Smlouva ACME 2023", sender="legal@acme.example", text="Dohoda v příloze.",
            date="2023-05-06T10:00:00Z", has_attachments=True,
            attachments=[Attachment("smlouva.csv", "text/csv", CSV)],
        )
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))

        async def exercise():
            async with self.stdio() as session:
                tools = {t.name: t for t in (await session.list_tools()).tools}
                expected = {
                    "mail_policy", "mail_search", "mail_sync", "mail_read",
                    "mail_attachment_preview", "mail_attachment_previews",
                    "mail_prepare_exception", "mail_exception_status",
                    "mail_exception_search", "mail_exception_read",
                    "mail_exception_attachment_preview", "mail_revoke_exception",
                }
                self.assertEqual(set(tools), expected)
                for name in ("mail_search", "mail_sync", "mail_exception_search"):
                    self.assertEqual(tools[name].input_schema["properties"]["max_results"]["maximum"], 7)
                self.assertIn("60 days", tools["mail_search"].description)
                self.assertEqual(tools["mail_read"].input_schema["properties"]["max_chars"]["maximum"], 5000)
                self.assertEqual(tools["mail_exception_read"].input_schema["properties"]["max_chars"]["maximum"], 5000)
                invalid = await session.call_tool("mail_search", {"query": "before:2023-10-01"})
                self.assertTrue(invalid.is_error)
                self.assertIn("Check mail_policy", invalid.content[0].text)
                self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())

                async def call(name, args=None):
                    result = await session.call_tool(name, args or {})
                    self.assertFalse(result.is_error, str(result.content))
                    return json.loads(result.content[0].text)

                initial_policy = await call("mail_policy")
                self.assertEqual(initial_policy["exceptions"]["active_grants"], [])
                self.assertEqual(initial_policy["exceptions"]["max_previews"], 10)

                req = {**REQUEST, "max_searches": 3, "max_reads": 2, "max_previews": 1}
                item = await call("mail_prepare_exception", req)
                key = dict(request_id=item["request_id"])
                self.assertEqual(await call("mail_exception_status", key), {"status": "pending"})
                self.assertFalse(self.provider.calls)
                self.enroll()
                page = self.form("/review", code=item["user_code"])
                for field in ("start_date", "end_date", "reason"):
                    self.assertIn(req[field], page.text)
                challenge = options(page)["challenge"]
                self.assertFalse(self.provider.calls)
                signed = self.key.response(challenge)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=signed).status_code, 200)
                self.assertEqual(self.form("/approve", challenge=challenge, credential=signed).status_code, 403)
                self.assertFalse(self.provider.calls)
                with patch("time.time", return_value=time.time() + item["interval"]):
                    approved = await call("mail_exception_status", key)
                self.assertEqual(approved["status"], "approved")
                grant_id = approved["grant"]["grant_id"]
                self.assertEqual(await call("mail_exception_status", key), {"status": "consumed"})

                active_policy = await call("mail_policy")
                self.assertEqual([g["grant_id"] for g in active_policy["exceptions"]["active_grants"]], [grant_id])

                search1 = await call("mail_exception_search", {"grant_id": grant_id, "query": "from:acme.example has:attachment"})
                self.assertEqual((search1["count"], search1["grant"]["remaining_searches"]), (1, 2))
                self.assertNotIn("body", search1["emails"][0])
                search2 = await call("mail_exception_search", {"grant_id": grant_id, "query": "filename:smlouva.csv"})
                self.assertEqual((search2["count"], search2["grant"]["remaining_searches"]), (1, 1))

                read = await call("mail_exception_read", {"grant_id": grant_id, "message_id": search1["emails"][0]["id"]})
                self.assertEqual((read["body"], read["grant"]["remaining_reads"]), ("Dohoda v příloze.", 1))
                att_id = read["attachments"][0]["attachment_id"]
                self.assertNotIn("content_base64", str(read))

                preview = await call("mail_exception_attachment_preview", {
                    "grant_id": grant_id, "message_id": "old", "attachment_id": att_id,
                })
                self.assertEqual((preview["status"], preview["grant"]["remaining_previews"]), ("ok", 0))
                self.assertIn("Čaj", str(preview))
                self.assertNotIn("content_base64", str(preview))

                revoked = await call("mail_revoke_exception", {"grant_id": grant_id})
                self.assertEqual((revoked["status"], revoked["revoked"]), ("revoked", 1))
                after_policy = await call("mail_policy")
                self.assertEqual(after_policy["exceptions"]["active_grants"], [])
                denied_after = await session.call_tool("mail_exception_search", {"grant_id": grant_id, "query": "ACME"})
                self.assertTrue(denied_after.is_error)

        asyncio.run(asyncio.wait_for(exercise(), timeout=30))
