import json
import os
import secrets
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from flask import Flask

from approval_kit import SlowDown, Unavailable
from authenticator import GOOGLE, OWNER, GoogleIssuer, enrollment, login, sha
from guard.approval import client, trust
from guard.gmail import GmailBackend
from guard.http import dispatch
from guard.imap import BODY, ImapBackend
from guard.model import Attachment, Message
from guard.service import Guard, Policy
from kit.api import decide, review, routes
from kit.policy import Policy as KitPolicy
from kit.store import SQLiteStore, State
from test_policy import Fake, PAN
from test_providers import Mailbox, sample
from test_quota import Blob

ORIGIN = "https://owner.example.org"
REQUEST = dict(start_date="2023-05-01", end_date="2023-05-12", subject="Pobyt", max_results=10)


def post(route, principal=None, **fields):
    return dispatch(route, json.dumps(fields).encode(), caller=principal, local_id="synthetic")


def fixture():
    return Fake(Message("old", "Pobyt", text="Order 42", date="2023-05-06T10:00:00Z"))


def settings(folder):
    api = Path(folder) / "api"
    api.write_text(secrets.token_urlsafe(), encoding="ascii")
    return dict(MAIL_APPROVAL_TRUST_DB=str(Path(folder) / "trust.sqlite"), MAIL_APPROVAL_ORIGIN=ORIGIN,
                MAIL_APPROVAL_APP_ID="mail-guard", MAIL_APPROVAL_AUDIENCE="agent-mail-guard",
                MAIL_APPROVAL_OWNER="owner", MAIL_APPROVAL_API_TOKEN_FILE=str(api),
                MAIL_APPROVAL_SITE_TOKEN_FILE=str(Path(folder) / "site"),
                MAIL_MAILBOX_ID="sample", MAIL_BACKEND="imap", MAIL_MAX_AGE_DAYS="60", MAIL_EXCEPTIONS="true",
                MAIL_APPROVAL_GOOGLE_CLIENT_ID=GOOGLE.client, MAIL_APPROVAL_OWNER_EMAIL=GOOGLE.email)


def google():
    return patch("approval_kit.proof.fetch", side_effect=GOOGLE.serve)


def registry(api_token, enrollment_token):
    operations = Path(__file__).resolve().parents[1] / "deploy" / "operations.json"
    resource = dict(type="mailbox", id="sample", owner="owner",
                    operations=json.loads(operations.read_text(encoding="utf-8")))
    app = dict(audience="agent-mail-guard", token_sha256=sha(api_token.encode()).hex(),
               enrollment_url="http://127.0.0.1:8080/api/owner_enrollment", enrollment_token=enrollment_token,
               resources=[resource])
    return dict(users={"owner": {"email": GOOGLE.email}}, apps={"mail-guard": app})


class Kit:
    """Exercise the Kit API and decision logic with separate stores, without a network."""

    def __init__(self, case, folder, entra=None):
        self.token = Path(os.environ["MAIL_APPROVAL_API_TOKEN_FILE"]).read_text("ascii")
        config = registry(self.token, secrets.token_urlsafe())
        if entra:
            entry = config["apps"]["mail-guard"]
            del entry["token_sha256"], entry["enrollment_token"]
            entry.update(entra=entra, enrollment_resource="api://00000000-0000-0000-0000-000000000005",
                         enrollment_url="https://guard.example.org/api/owner_enrollment")
        self.policy = KitPolicy(ORIGIN, config, azure=bool(entra))
        self.state = State(SQLiteStore(str(Path(folder) / "kit.sqlite")))
        self.session = dict(app="mail-guard", owner="owner")
        self.app = Flask(__name__)
        self.app.register_blueprint(routes(self.policy, self.state))
        self.app.register_error_handler(Unavailable, lambda exc: ({"error": "invalid"}, 403))
        self.fetch = case.enterContext(patch("approval_kit.client.fetch", side_effect=self.call))

    def call(self, url, *, data, headers, status):
        assert url.startswith(ORIGIN + "/access/")
        response = self.app.test_client().open(url, method="GET" if data is None else "POST", data=data, headers=headers)
        if response.status_code != status:
            raise Unavailable()
        return response.json

    def enroll(self, azure=False):
        authority = trust(azure=azure)
        start = authority.sync(**login())
        if "challenge" in start:
            authority.sync(**enrollment(OWNER, start["issuer"], start["challenge"]))
        pin = dict(email=GOOGLE.email, credential=authority.anchor())
        self.state.run(lambda data, now: data["pins"].update({self.policy.pin_key("mail-guard", "owner"): pin}))

    def review(self, code):
        return self.state.run(lambda data, now: review(self.policy, data, now, self.session, "sid", code))

    def finish(self, challenge, allow):
        assertion = OWNER.assertion(challenge) if allow else None
        self.state.run(lambda data, now: decide(self.policy, data, now, self.session, "sid", challenge, assertion, allow))

    def decide(self, code, allow=True, azure=False):
        if not self.state.store.read("installation")["pins"]:
            self.enroll(azure)
        evaluation, _, challenge = self.review(code)
        self.finish(challenge, allow)
        return evaluation["context"]["authorization_details"][0]["parameters"]


class ApprovalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(self.tmp), clear=True))
        for name in ("MAIL_BACKEND", "MAIL_EXCEPTIONS", "MAIL_MAX_AGE_DAYS"):
            del self.env[name]
        self.enterContext(google())
        self.kit = Kit(self, self.tmp)
        provider = self.enterContext(patch("guard.http.configured", side_effect=AssertionError("No mail access")))
        self.addCleanup(provider.assert_not_called)

    def prepare(self):
        status, item = post("prepare_approval_test")
        self.assertEqual((status, item.get("status")), (200, "pending"))
        self.assertEqual(set(item), {"status", "request_id", "user_code", "verification_uri", "interval", "expires_at"})
        return item, dict(request_id=item["request_id"])

    def test_opt_in_requires_a_caller_an_enrolled_key_and_exact_input(self):
        policy = post("policy")
        for flag in (None, "false", "True", "1"):
            if flag:
                self.env["MAIL_APPROVAL_TEST"] = flag
            for route in ("prepare_approval_test", "approval_test_status"):
                self.assertEqual(post(route)[0], 404)
        self.env["MAIL_APPROVAL_TEST"] = "true"
        self.assertEqual(post("policy"), policy)
        self.assertEqual(post("prepare_approval_test")[0], 404)
        trust(azure=False).sync(**login())
        self.assertEqual(post("prepare_approval_test")[0], 404)
        self.kit.enroll()
        self.assertEqual(dispatch("prepare_approval_test", b"{}")[0], 404)
        for field in ("owner", "description", "parameters", "mode", "purpose", "operation", "mailbox", "request_id"):
            self.assertEqual(post("prepare_approval_test", **{field: "TEST"})[0], 400)
        key = "a" * 32
        for raw in (b"[]", b"{}", b'{"request_id":1}', b'{"request_id":"short"}',
                    json.dumps(dict(request_id=key, owner="other")).encode(),
                    ('{"request_id":"%s","request_id":"%s"}' % (key, key)).encode()):
            self.assertEqual(dispatch("approval_test_status", raw, local_id="synthetic")[0], 400)
        self.kit.fetch.assert_not_called()

    def test_bound_verified_and_consumed_once_even_with_concurrent_polls(self):
        self.env["MAIL_APPROVAL_TEST"] = "true"
        self.kit.enroll()
        item, key = self.prepare()
        self.assertEqual(self.prepare()[0], item)
        self.assertEqual(dispatch("prepare_approval_test", b"{}", local_id="other")[0], 409)
        self.assertEqual(self.kit.decide(item["user_code"]), {"mode": "TEST"})
        raw = json.dumps(key).encode()
        self.assertEqual(dispatch("approval_test_status", raw, local_id="other")[0], 404)
        for change in (dict(MAIL_APPROVAL_TEST="false"), dict(MAIL_MAILBOX_ID="another")):
            with patch.dict(self.env, change):
                self.assertEqual(post("approval_test_status", **key)[0], 404)
        with ThreadPoolExecutor(4) as pool:
            replies = list(pool.map(lambda _: post("approval_test_status", **key), range(8)))
        self.assertEqual(replies.count((200, {"status": "completed", "verified": True})), 1)
        self.assertEqual(sum(code == 429 or data == {"status": "consumed"} for code, data in replies), 7)
        self.assertEqual(post("approval_test_status", **key), (200, {"status": "consumed"}))
        self.assertEqual(dispatch("approval_test_status", raw, local_id="other")[0], 404)

    def test_rejects_missing_evidence_and_even_signed_non_test_parameters(self):
        self.env["MAIL_APPROVAL_TEST"] = "true"
        self.kit.enroll()
        item, key = self.prepare()
        self.kit.decide(item["user_code"])

        def omit_proof(*args, **kwargs):
            reply = self.kit.call(*args, **kwargs)
            if reply.get("decision") is True:
                del reply["context"]["proof"]
            return reply

        self.kit.fetch.side_effect = omit_proof
        self.assertEqual(post("approval_test_status", **key)[0], 404)
        self.kit.fetch.side_effect = self.kit.call
        with patch("time.time", return_value=time.time() + 301):
            self.assertEqual(post("approval_test_status", **key), (200, {"status": "expired"}))
            item = client(azure=False).prepare(["local", "synthetic"], {"mode": "OTHER"},
                                               operation="approval_test", purpose="approval_test")
            self.kit.decide(item["user_code"])
            self.assertEqual(post("approval_test_status", request_id=item["request_id"])[0], 404)

    def test_pending_denial_expiry_and_limits_without_message_charges(self):
        self.env.update(MAIL_APPROVAL_TEST="true", MAIL_DAILY_MESSAGES="1",
                        MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
        self.kit.enroll()
        with patch("time.time", return_value=int(time.time())) as clock:
            item, key = self.prepare()
            self.assertEqual(post("approval_test_status", **key), (200, {"status": "pending"}))
            self.assertEqual(post("approval_test_status", **key)[0], 429)
            self.kit.decide(item["user_code"], allow=False)
            clock.return_value += item["interval"]
            self.assertEqual(post("approval_test_status", **key), (200, {"status": "denied"}))
            item, key = self.prepare()
            self.kit.decide(item["user_code"])
            clock.return_value += 300
            self.assertEqual(post("approval_test_status", **key), (200, {"status": "expired"}))
            item, key = self.prepare()
            self.kit.decide(item["user_code"], allow=False)
            self.assertEqual(post("approval_test_status", **key), (200, {"status": "denied"}))
            self.assertEqual(post("prepare_approval_test")[0], 429)


class Historical(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(self.tmp), clear=True))
        self.enterContext(google())
        self.kit = Kit(self, self.tmp)
        self.provider = fixture()
        self.detector = None
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(
            self.provider, Policy.from_env(), self.detector)))

    def prepare(self, caller=None, **changes):
        status, item = post("prepare_exception", caller, **{**REQUEST, **changes})
        self.assertEqual(status, 200)
        self.assertEqual(set(item), {"status", "request_id", "expires_at", "user_code", "verification_uri", "interval"})
        self.assertEqual(item["verification_uri"], ORIGIN + "/")
        self.assertRegex(item["user_code"], "^[A-Z2-9]{4}-[A-Z2-9]{4}$")
        return item

    def decide(self, item, allow=True, azure=False):
        self.kit.decide(item["user_code"], allow, azure=azure)
        return dict(request_id=item["request_id"])

    def test_no_implicit_request_or_broader_rights(self):
        for query in ("after:2023/05/01", "before:2023-10-01", "older_than:2y", "newer_than:365d", "before:1000000"):
            self.assertEqual(post("search", query=query)[0], 422)
        self.assertEqual(post("search", max_results=101)[0], 422)
        self.assertEqual(post("attachments", message_id="old")[0], 422)
        self.assertEqual(post("read", message_id="old")[0], 422)
        self.assertIn("60 days", post("search", query="Pobyt")[1]["scope_note"])
        self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())
        self.kit.fetch.assert_not_called()
        self.env["MAIL_EXCEPTIONS"] = "false"
        self.assertEqual(post("prepare_exception", **REQUEST)[0], 404)
        self.assertEqual(post("exception_status", request_id="x")[0], 404)
        self.assertEqual(post("search", query="before:2023/10/01")[1]["emails"], [])
        self.assertIsNone(post("read", message_id="old")[1]["body"])

    def test_window_and_filter_are_not_agent_configurable(self):
        for changes in (dict(start_date="2023-05-12"), dict(end_date="2023-05-32"), dict(end_date="2023-10-01"),
                        dict(end_date="2099-01-01"), dict(max_results=11), dict(max_results=True),
                        dict(subject=""), dict(subject='X" OR in:anywhere'), dict(subject="a\nb"), dict(subject="--")):
            self.assertEqual(post("prepare_exception", **{**REQUEST, **changes})[0], 422)
        for extra in ("query", "caller", "mailbox", "max_days", "max_chars", "include_attachments",
                      "owner", "purpose", "app_id", "audience", "operation"):
            self.assertEqual(post("prepare_exception", **REQUEST, **{extra: "agent"})[0], 400)
        self.env.update(MAIL_EXCEPTION_MAX_RESULTS="20", MAIL_EXCEPTION_MAX_DAYS="180", MAIL_MAX_RESULTS="22")
        limits = post("policy")[1]["exceptions"]
        self.assertEqual((limits["max_days"], limits["max_results"]), (180, 20))
        item = self.prepare(end_date="2023-10-01", max_results=20)
        self.assertEqual(post("exception_status", **self.decide(item))[1]["count"], 1)
        self.env["MAIL_ACCESS"] = "preview"
        self.assertFalse(post("policy")[1]["exceptions"]["enabled"])
        self.assertEqual(post("prepare_exception", **REQUEST)[0], 422)
        self.assertEqual(self.provider.calls, [('after:2023-04-30 before:2023-10-02 subject:"Pobyt"', 20, "")])

    def test_dedup_rate_and_attempt_budget(self):
        self.kit.enroll()
        item = self.prepare()
        self.assertEqual(self.prepare(), item)
        self.assertEqual(post("prepare_exception", **{**REQUEST, "subject": "Different"})[0], 409)
        key = dict(request_id=item["request_id"])
        self.assertEqual(post("exception_status", **key), (200, {"status": "pending"}))
        self.assertEqual(post("exception_status", **key)[0], 429)
        for _ in range(5):
            self.assertIsNone(self.kit.review("00000000"))
        self.assertRaises(SlowDown, self.kit.review, item["user_code"])
        with patch("time.time", return_value=time.time() + 61):
            self.decide(item, False)
            self.assertEqual(post("exception_status", **key)[1], {"status": "denied"})
            for _ in range(2):
                denied = self.decide(self.prepare(), False)
                self.assertEqual(post("exception_status", **denied)[1], {"status": "denied"})
            self.assertEqual(post("prepare_exception", **REQUEST)[0], 429)
        self.assertFalse(self.provider.calls)

    def test_expiry_before_decision_before_claim_and_after_read(self):
        self.kit.enroll()
        with patch("time.time", return_value=int(time.time())) as clock:
            item = self.prepare()
            _, _, challenge = self.kit.review(item["user_code"])
            clock.return_value += 300
            self.assertRaises(Unavailable, self.kit.finish, challenge, True)
            key = self.decide(self.prepare())
            clock.return_value += 300
            self.assertEqual(post("exception_status", **key), (200, {"status": "expired"}))
            self.assertFalse(self.provider.calls)
            key = self.decide(self.prepare())
            self.detector = Mock()

            def slow(_):
                clock.return_value += 300
                return False

            self.detector.attack.side_effect = slow
            self.assertEqual(post("exception_status", **key), (200, {"status": "expired"}))

    def test_blob_caller_mailbox_and_concurrent_claim(self):
        tenant, audience, app, oid = [f"00000000-0000-0000-0000-00000000000{i}" for i in range(1, 5)]
        ids = dict(tenant_id=tenant, audience=audience, client_id=app, object_id=oid)
        self.kit = Kit(self, self.tmp, entra=ids)
        self.env.update(MAIL_APPROVAL_API_RESOURCE="api://" + audience,
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust")
        authority = "https://login.microsoftonline.com/" + tenant
        issuer = GoogleIssuer()
        token = issuer.token(None, iss=authority + "/v2.0", ver="2.0", tid=tenant, aud=audience, azp=app, oid=oid)

        def keys(url):
            if url == authority + "/discovery/v2.0/keys":
                return issuer.jwks()
            return GOOGLE.serve(url)

        remote = Blob()
        with patch("guard.approval.managed_identity_token", return_value=token) as identity, \
                patch("approval_kit.proof.fetch", side_effect=keys), \
                patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=remote):
            self.assertEqual(post("policy", "first")[0], 200)
            identity.assert_not_called()
            item = self.prepare("first")
            identity.assert_called_with(self.env["MAIL_APPROVAL_API_RESOURCE"])
            self.assertEqual(post("prepare_exception", "second", **REQUEST)[0], 409)
            key = self.decide(item, azure=True)
            self.assertEqual(post("exception_status", "second", **key)[0], 404)
            with patch.dict(self.env, MAIL_MAILBOX_ID="other"):
                self.assertEqual(post("exception_status", "first", **key)[0], 404)
            self.assertEqual(post("exception_status", "first", **key, subject="Changed")[0], 400)
            with ThreadPoolExecutor(4) as pool:
                outcomes = list(pool.map(lambda _: post("exception_status", "FIRST", **key), range(8)))
            self.assertEqual(sum("emails" in payload for _, payload in outcomes), 1)
            self.assertEqual(sum(status == 429 or payload == {"status": "consumed"} for status, payload in outcomes), 7)
            self.assertEqual(post("exception_status", "first", **key), (200, {"status": "consumed"}))
            self.assertEqual(len(self.provider.calls), 1)
            self.assertNotIn("Order 42", str(remote.data))
            self.assertNotIn(REQUEST["subject"], str(remote.data))

    def test_sqlite_concurrent_requests_and_reopened_claim(self):
        with ThreadPoolExecutor(6) as pool:
            replies = list(pool.map(lambda _: self.prepare(), range(12)))
            self.assertEqual(len({r["request_id"] for r in replies}), 1)
            key = self.decide(replies[0])
            raw = json.dumps(key).encode()
            self.assertEqual(dispatch("exception_status", raw, local_id="different")[0], 404)
            self.assertEqual(dispatch("exception_status", raw)[0], 404)
            replies = list(pool.map(lambda _: post("exception_status", **key), range(12)))
        self.assertEqual(sum("emails" in data for _, data in replies), 1)
        self.assertEqual(len(self.provider.calls), 1)
        self.assertEqual(post("exception_status", **key), (200, {"status": "consumed"}))

    def test_post_filter_and_normal_protections_even_if_provider_overmatches(self):
        self.env.update(MAIL_BACKEND="gmail", MAIL_ALLOWED_SENDERS="shop@example.org", MAIL_ALLOWED_LABELS="INBOX",
                        MAIL_ORIGINAL_LINKS="true", MAIL_MAX_CHARS="80")

        def message(key, **changes):
            fields = dict(subject="Summer POBYT", sender="shop@example.org", date="2023-05-01T01:00:00+01:00",
                          text="hidden", labels=["INBOX"])
            return Message(key, **{**fields, **changes})

        self.provider = Fake(message("ok", text="Card: " + PAN + " " + "z" * 120,
                                     attachments=[Attachment("x.pdf", "application/pdf", b"attachment-data")]),
                             message("before", date="2023-05-01T00:00:00+02:00"),
                             message("after", date="2023-05-12T00:00:00Z"), message("invalid", date=None),
                             message("naive", date="2023-05-02T14:00:00"), message("else", subject="Other"),
                             message("from", sender="other@example.org"), message("folder", labels=["TRASH"]),
                             message("security", text="Password reset"), message("detected", text="flagged"),
                             message("over", text="extra"))
        self.detector = Mock()
        self.detector.attack.side_effect = lambda doc: "flagged" in doc
        key = self.decide(self.prepare())
        status, result = post("exception_status", **key)
        self.assertEqual((status, result["status"], result["count"], result["withheld"]), (200, "completed", 3, 2))
        self.assertEqual(len(result["emails"][0]["body"]), 80)
        self.assertEqual(self.provider.calls, [('after:1682899199 before:1683849600 subject:"Pobyt"', 10, "")])
        for field in ("hidden", PAN, "attachment-data", "flagged", "extra", "original_url", "'id'", "next_page_token"):
            self.assertNotIn(field, str(result))
        self.assertNotIn(PAN, str(self.detector.attack.call_args_list))
        self.assertEqual(post("read", message_id="ok")[0], 422)
        self.assertEqual(post("attachments", message_id="ok")[0], 422)

    def test_imap_checks_utc_before_loading_and_gmail_never_requests_files(self):
        self.provider = ImapBackend()
        mailbox = Mailbox(sample().as_bytes())
        self.kit.enroll()
        with patch("time.time", return_value=2000000000), \
                patch.object(self.provider, "_connect", return_value=nullcontext(mailbox)):
            key = self.decide(self.prepare(start_date="2031-01-31", end_date="2031-02-01", subject="knihy"))
            self.assertEqual(post("exception_status", **key)[1]["count"], 0)
            self.assertFalse(any(c[-1] == BODY for c in mailbox.calls))
            key = self.decide(self.prepare(start_date="2031-02-01", end_date="2031-02-02", subject="knihy"))
            results = post("exception_status", **key)[1]["emails"]
            self.assertEqual(len(results), 2)
            self.assertIn("Termín vrácení", results[0]["body"])
            self.assertNotIn("attachment", str(results))
        self.env["MAIL_BACKEND"] = "gmail"
        self.provider = GmailBackend("https://gateway.example.org/mcp")
        value = dict(Id="abc", Subject="Pobyt", DateTimeReceived="2023-05-02T00:00:00Z")
        with patch.object(self.provider.client, "call", side_effect=[dict(Emails=[value]), dict(value, Body="Hotel")]) as call:
            key = self.decide(self.prepare(max_results=1))
            self.assertEqual(post("exception_status", **key)[1]["emails"][0]["body"], "Hotel")
            self.assertEqual(call.call_args.args, ("gmail_GetEmail", {"id": "abc"}))

    def test_policy_drift_storage_failure_detector_failure_and_no_retry(self):
        key = self.decide(self.prepare())
        with patch.dict(self.env, MAIL_MAX_AGE_DAYS="30"):
            self.assertEqual(post("exception_status", **key)[0], 404)
        self.assertFalse(self.provider.calls)
        key = self.decide(self.prepare())
        with patch("guard.quota.SQLiteStore.update", side_effect=OSError("private")), self.assertLogs(level="ERROR") as logs:
            self.assertEqual(post("exception_status", **key)[0], 502)
        self.assertNotIn("private", str(logs.output))
        self.assertFalse(self.provider.calls)
        self.detector = Mock()
        self.detector.attack.side_effect = TimeoutError()
        with self.assertLogs(level="ERROR"):
            self.assertEqual(post("exception_status", **key)[0], 404)
        self.assertEqual(post("exception_status", **key)[1], {"status": "consumed"})

    def test_charged_before_release_and_not_retrievable_after_quota_failure(self):
        self.env.update(MAIL_DAILY_MESSAGES="1", MAIL_DAILY_BYTES="10000", MAIL_DAILY_OPERATIONS="8",
                        MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
        key = self.decide(self.prepare())
        self.assertEqual(post("exception_status", **key)[1]["count"], 1)
        key = self.decide(self.prepare())
        self.assertEqual(post("exception_status", **key)[0], 429)
        self.assertEqual(post("exception_status", **key)[1], {"status": "consumed"})
