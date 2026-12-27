"""Loopback MCP and synthetic mail only; also runs from stdin inside the built image."""

import asyncio
import json
import os
import secrets
import socket
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request
from uuid import uuid4

import httpx2
import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

import mcp_server
from guard.azure import open_request
from guard.http import MAX_REQUEST
from guard.imap import ImapBackend
from guard.model import Attachment, Message, SearchPage, SyncPage
from guard.quota import SQLiteStore


class Synthetic:
    def get(self, key, *, with_attachments=False):
        if key == "broken":
            raise RuntimeError("private")
        subject = "Password reset" if key == "reset" else "Receipt"
        return Message(key, subject, text="Order 1034 https://example.org/track?key=private",
                       has_attachments=True, attachments=[Attachment("bill.pdf", "application/pdf", b"private")])

    def search(self, query, wanted, page_token):
        return SearchPage([self.get("order")], None)

    def sync(self, state, wanted):
        return SyncPage([self.get("order")], dict(provider="fake"), False)


class Hosted(unittest.TestCase):
    def setUp(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "token"
        self.token = secrets.token_urlsafe()
        path.write_text(self.token)
        env = dict(MAIL_BACKEND="imap", MAIL_TOKEN_FILE=str(path), MAIL_DETECTOR="off", MAIL_MAX_RESULTS="2")
        if os.name == "nt":
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]  # Windows TLS initialization
        self.env = self.enterContext(patch.dict(os.environ, env, clear=True))
        self.provider = self.enterContext(patch("guard.imap.ImapBackend", return_value=Synthetic()))

    def start(self):
        sock = self.enterContext(socket.socket())
        sock.bind(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        server = uvicorn.Server(uvicorn.Config(mcp_server.application(), log_config=None, access_log=False,
                                               proxy_headers=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(setattr, server, "should_exit", True)
        deadline = time.monotonic() + 5
        while thread.is_alive() and not server.started and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(server.started)

    def post(self, method, params=None, *, token=None, status=200, path="/mcp", **headers):
        request = dict(jsonrpc="2.0", method=method)
        if not method.startswith("notifications/"):
            request["id"] = 7
        if params is not None:
            request["params"] = params
        headers.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        if method != "initialize":
            headers["MCP-Protocol-Version"] = "2025-11-25"
        if token != "":
            headers["Authorization"] = "Bearer " + (token or self.token)
        req = Request(self.url.removesuffix("/mcp") + path, data=json.dumps(request).encode(), headers=headers)
        try:
            response = open_request(req, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            raw = response.read()
            self.assertEqual(response.status, status, raw[:300])
            self.assertNotIn(b"private", raw)
            self.assertNotIn("Mcp-Session-Id", response.headers)
            if status == 200:
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                result = json.loads(raw)
                self.assertEqual(result["id"], 7)
                return result["result"]
            if status == 202:
                self.assertFalse(raw)

    def call(self, name, *, token=None, error=False, **args):
        result = self.post("tools/call", dict(name="mail_" + name, arguments=args), token=token)
        self.assertEqual(result.get("isError", False), error, result)
        text = result["content"][0]["text"]
        return text if error else json.loads(text)

    def test_initialize_list_call_and_boundaries(self):
        self.start()
        hello = self.post("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                             clientInfo=dict(name="test", version="1")))
        self.assertEqual(hello["protocolVersion"], "2025-11-25")
        self.assertIn("tools", hello["capabilities"])
        self.post("notifications/initialized", status=202)
        tools = {t["name"] for t in self.post("tools/list")["tools"]}
        self.assertEqual(tools, {"mail_search", "mail_policy", "mail_sync", "mail_read"})
        self.assertEqual(self.call("policy")["max_results"], 2)
        self.assertEqual(self.call("search")["emails"][0]["id"], "order")
        self.assertTrue(self.call("sync")["next_cursor"])
        self.assertIn("[redacted]", self.call("read", message_id="order")["body"])
        self.assertIsNone(self.call("read", message_id="reset")["body"])
        with self.assertLogs(level="ERROR") as logs:
            self.assertEqual(self.call("read", message_id="broken", error=True), "Mail service unavailable.")
        self.assertNotIn("private", str(logs.output))
        self.provider.reset_mock()
        for name in ("prepare_exception", "attachment_status", "attachment_preview", "owner_enrollment"):
            self.call(name, error=True)
        self.call("search", caller="other", error=True)
        self.call("search", max_results=3, error=True)
        self.post("tools/call", dict(name="mail_read", arguments={"message_id": "a" * MAX_REQUEST}), status=413)
        self.post("tools/list", token="", status=401, **{"X-MS-CLIENT-PRINCIPAL-ID": "trusted"})
        self.post("initialize", token="wrong", status=401)
        self.post("tools/call", token="wrong", status=401)
        self.post("tools/list", Origin="https://example.org", status=403)
        self.post("tools/list", Host="example.org", status=421)
        self.post("tools/list", path="/api/owner_enrollment", status=404)
        with self.assertRaises(HTTPError) as denied:
            open_request(Request(self.url, headers={"Authorization": "Bearer " + self.token}), timeout=5)
        with denied.exception as response:
            self.assertEqual((response.status, response.headers.get("Allow")), (405, "POST"))
        self.provider.assert_not_called()

    def test_metadata_only_never_advertises_or_executes_read(self):
        self.env["MAIL_ACCESS"] = "metadata"
        self.start()
        self.assertNotIn("mail_read", {t["name"] for t in self.post("tools/list")["tools"]})
        self.call("read", message_id="order", error=True)
        self.provider.assert_not_called()
        self.assertIsNone(self.call("search")["emails"][0]["snippet"])

    def test_sdk_client_with_sanitized_previews(self):
        self.env.update(MAIL_ATTACHMENT_PREVIEWS="true", MAIL_CONVERTER_URL="https://example.org/convert",
                        MAIL_CONVERTER_TOKEN_FILE="unused", MAIL_DETECTOR="local", MAIL_PROMPT_TOKEN_FILE="unused")
        inspect = self.enterContext(patch("guard.detector.LocalShield.attack", return_value=False))
        convert = self.enterContext(patch("guard.documents.convert", return_value=dict(
            status="ok", blocks=[["page", "Receipt https://example.org/order?ref=private"]])))
        self.start()

        async def exercise():
            async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + self.token}, trust_env=False) as client:
                async with streamable_http_client(self.url, http_client=client) as streams, ClientSession(*streams) as session:
                    await session.initialize()
                    names = {t.name for t in (await session.list_tools()).tools}
                    self.assertIn("mail_attachment_previews", names)
                    self.assertNotIn("mail_prepare_attachment", names)
                    result = await session.call_tool("mail_read", {"message_id": "order"})
                    self.assertFalse(result.is_error, result.content)
                    key = json.loads(result.content[0].text)["attachments"][0]["attachment_id"]
                    result = await session.call_tool("mail_attachment_previews",
                                                     {"message_id": "order", "attachment_ids": [key]})
                    self.assertFalse(result.is_error, result.content)
                    self.assertIn("[redacted]", result.content[0].text)
                    self.assertNotIn("private", result.content[0].text)
                    self.assertNotIn("content_base64", result.content[0].text)
                    return key

        key = asyncio.run(asyncio.wait_for(exercise(), 15))
        self.assertNotIn("private", str(inspect.call_args_list))
        convert.assert_called_once()
        inspect.return_value = True
        self.assertEqual(self.call("attachment_preview", message_id="order", attachment_id=key)["status"], "withheld")
        convert.assert_called_once()
        inspect.side_effect = RuntimeError("private")
        with self.assertLogs(level="ERROR"):
            self.assertEqual(self.call("read", message_id="order")["security_category"], "detector_unavailable")

    def signed_identity(self):
        del self.env["MAIL_TOKEN_FILE"]
        tenant, audience, first = (str(uuid4()) for _ in range(3))
        self.env.update(MAIL_MCP_TENANT_ID=tenant, MAIL_MCP_AUDIENCE=audience, ALLOWED_CALLER_OBJECT_IDS=first)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
        self.enterContext(patch("jwt.PyJWKClient.fetch_data", return_value={"keys": [dict(public, kid="test")]}))
        now = int(time.time())
        claims = dict(iss=f"https://login.microsoftonline.com/{tenant}/v2.0", aud=audience, oid=first, tid=tenant, ver="2.0",
                      idtyp="app", roles=["MailGuard.Read"], iat=now, nbf=now, exp=now + 60)

        def signed(**changes):
            return jwt.encode({**claims, **changes}, key, algorithm="RS256", headers={"kid": "test"})

        return signed, claims

    def test_hosted_trial_requires_signed_platform_identity_and_exact_sandbox_host(self):
        signed, claims = self.signed_identity()
        del claims["roles"]
        claims["azp"] = str(uuid4())
        self.env.update(MAIL_MCP_HOSTED_TRIAL_APP_ID=claims["azp"], MAIL_ACCESS="metadata",
                        ADC_SANDBOX_ID=str(uuid4()), ADC_PROXY_DNS_SUFFIX="swedencentral.adcproxy.io")
        host = f"{self.env['ADC_SANDBOX_ID']}--8080.swedencentral.adcproxy.io"

        self.provider.return_value = ImapBackend()
        self.start()
        self.post("tools/list", Host=host, token="", status=401, **{"X-MS-CLIENT-PRINCIPAL": "ignored"})
        for changes in (dict(oid=str(uuid4())), dict(azp=str(uuid4()), roles=["MailGuard.Read"]),
                        dict(aud=str(uuid4())), dict(tid=str(uuid4())), dict(iss="other"),
                        dict(idtyp="user"), dict(scp="delegated"), dict(exp=0)):
            self.post("tools/list", Host=host, token=signed(**changes), status=401)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.post("tools/list", Host=host, token=jwt.encode(claims, other, algorithm="RS256", headers={"kid": "test"}),
                  status=401)
        self.post("tools/list", Host=f"{uuid4()}--8080.swedencentral.adcproxy.io", token=signed(), status=421)
        hello = self.post("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                             clientInfo=dict(name="trial", version="1")), Host=host, token=signed())
        self.assertIn("tools", hello["capabilities"])
        tools = self.post("tools/list", Host=host, token=signed())["tools"]
        self.assertEqual({t["name"] for t in tools}, {"mail_policy", "mail_search", "mail_sync"})
        policy = self.post("tools/call", dict(name="mail_policy", arguments={}), Host=host, token=signed())
        self.assertEqual(json.loads(policy["content"][0]["text"])["access"], "metadata")
        self.provider.assert_not_called()
        with patch("guard.imap.ReadOnlyIMAP") as connect, self.assertLogs(level="ERROR"):
            result = self.post("tools/call", dict(name="mail_search", arguments={"max_results": 1}),
                               Host=host, token=signed())
        connect.assert_not_called()
        self.assertTrue(result["isError"])
        self.assertEqual(result["content"][0]["text"], "Mail service unavailable.")

    def test_hosted_trial_rejects_mail_credentials_and_ambiguous_settings(self):
        self.signed_identity()
        self.env.update(MAIL_MCP_HOSTED_TRIAL_APP_ID=str(uuid4()), MAIL_ACCESS="metadata",
                        ADC_SANDBOX_ID=str(uuid4()), ADC_PROXY_DNS_SUFFIX="westus2.adcproxy.io")
        mcp_server.application()
        for settings in (dict(MAIL_TOKEN_FILE="unused"), dict(MAIL_BACKEND="gmail"), dict(MAIL_ACCESS="read"),
                         dict(IMAP_PASSWORD_FILE="unused"), dict(IMAP_USER="unused"), dict(KEY_VAULT_URI="unused"),
                         dict(MAIL_MCP_HOST="localhost"), dict(ADC_SANDBOX_ID="bad:*"),
                         dict(ADC_PROXY_DNS_SUFFIX="westus2.adcproxy.io.evil.example"), dict(MAIL_DAILY_OPERATIONS="2"),
                         dict(ALLOWED_CALLER_OBJECT_IDS=f"{uuid4()},{uuid4()}"), dict(MAIL_MCP_HOSTED_TRIAL_APP_ID="")):
            with self.subTest(settings=settings), patch.dict(self.env, settings), self.assertRaises(ValueError):
                mcp_server.application()
        for name in ("ADC_SANDBOX_ID", "ADC_PROXY_DNS_SUFFIX"):
            with self.subTest(missing=name), patch.dict(self.env), self.assertRaises(KeyError):
                del self.env[name]
                mcp_server.application()

    def test_signed_identity_is_request_local_and_storage_failure_stops_mail(self):
        signed, claims = self.signed_identity()
        first, second = claims["oid"], str(uuid4())
        self.env.update(ALLOWED_CALLER_OBJECT_IDS=first + "," + second, MAIL_DAILY_OPERATIONS="2",
                        MAIL_MAILBOX_ID="example", MAIL_QUOTA_BLOB_URL="https://example.blob.core.windows.net/quota",
                        IDENTITY_ENDPOINT="unused", IDENTITY_HEADER="unused")

        self.start()
        for changes in (dict(aud=str(uuid4())), dict(oid=str(uuid4())), dict(roles=[]), dict(idtyp="user"),
                        dict(iss="other"), dict(tid=str(uuid4())), dict(exp=0)):
            self.post("tools/list", token=signed(**changes), status=401)
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.post("tools/list", token=jwt.encode(claims, other, algorithm="RS256", headers={"kid": "test"}), status=401)
        with patch("guard.quota.BlobStore.add", side_effect=OSError("private")), self.assertLogs(level="ERROR"):
            self.assertEqual(self.call("search", token=signed(), error=True), "Quota unavailable.")
        self.provider.assert_not_called()
        directory = self.enterContext(tempfile.TemporaryDirectory())
        counters = SQLiteStore(str(Path(directory) / "counters"))
        with patch("guard.quota.BlobStore", return_value=counters), ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda oid: self.call("search", token=signed(oid=oid)), (first, second)))
            self.assertEqual([r["count"] for r in results], [1, 1])
            self.call("search", token=signed())
            self.assertEqual(self.call("search", token=signed(), error=True), "Daily limit reached.")
            self.call("search", token=signed(oid=second))

    def test_no_implicit_security_downgrades(self):
        for settings in (dict(MAIL_EXCEPTIONS="true"), dict(MAIL_ATTACHMENT_ORIGINALS="true"),
                         dict(MAIL_QUOTA_DB="/tmp/state"), dict(MAIL_DAILY_MESSAGES="3"),
                         dict(MAIL_ATTACHMENT_PREVIEWS="true"), dict(ALLOWED_CALLER_OBJECT_IDS="other"),
                         dict(MAIL_DETECTOR="unknown")):
            with self.subTest(settings=settings), patch.dict(self.env, settings), self.assertRaises((ValueError, KeyError)):
                mcp_server.application()
        del self.env["MAIL_DETECTOR"]
        self.assertRaises(ValueError, mcp_server.application)


if __name__ == "__main__":
    unittest.main()
