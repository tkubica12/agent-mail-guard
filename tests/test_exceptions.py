import errno
import io
import json
import os
import secrets
import socket
import ssl
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from http.client import HTTPResponse
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import URLError

from flask import Flask

from approval_kit import SlowDown, Unavailable
from approval_kit.client import EVALUATE, REQUESTS
from approval_kit.proof import fetch
from authenticator import GOOGLE, OWNER, GoogleIssuer, enrollment, login, sha
from guard.approval import client, trust
from guard.gmail import GmailBackend
from guard.http import dispatch
from guard.imap import BODY, ImapBackend
from guard.model import Attachment, Message
from guard.quota import configured_quota
from guard.service import Guard, Policy, configured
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


def http_reply(code, body, headers=b"Content-Type: application/json\r\n"):
    data = f"HTTP/1.1 {code} Test\r\n".encode() + headers + b"\r\n" + body
    response = HTTPResponse(Mock(makefile=Mock(return_value=io.BytesIO(data))))
    response.begin()
    return response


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
        case.enterContext(patch("guard.poll._connection", side_effect=self.connection))

    def connection(self, base, end):
        assert base == ORIGIN
        connection = Mock()

        def receive():
            (method, path), options = connection.request.call_args
            data = options.get("body")
            if method == "POST":
                assert path == EVALUATE and data and options["headers"]["Content-Type"] == "application/json"
                assert "Idempotency-Key" not in options["headers"]
            else:
                assert method == "GET" and data is None
            connection.sock = None
            reply = self.fetch(base + path, data=data, headers=options["headers"], status=200)
            return reply if isinstance(reply, HTTPResponse) else http_reply(200, json.dumps(reply).encode())

        connection.getresponse.side_effect = receive
        return connection

    def call(self, url, *, data, headers, status):
        assert url.startswith(ORIGIN + "/access/")
        response = self.app.test_client().open(url, method="GET" if data is None else "POST", data=data, headers=headers)
        if response.status_code != status:
            raise Unavailable()
        return response.json

    def lose_evaluation(self, fault):
        def respond(*args, **kwargs):
            reply = self.call(*args, **kwargs)
            if kwargs["data"] is None:
                return reply
            assert reply["decision"] is True and "proof" in reply["context"]
            if isinstance(fault, Exception):
                raise fault
            return fault

        self.fetch.reset_mock()
        self.fetch.side_effect = respond

    @contextmanager
    def dropped_poll(self, case, key):
        def lose_first(*args, **kwargs):
            reply = self.call(*args, **kwargs)
            if self.fetch.call_count == 1:
                raise ConnectionResetError()
            return reply

        self.fetch.reset_mock()
        self.fetch.side_effect = lose_first
        try:
            yield
        finally:
            self.fetch.side_effect = self.call
        lookup = (ORIGIN + REQUESTS + "/" + key["request_id"], True)
        case.assertEqual([(call.args[0], call.kwargs["data"] is None) for call in self.fetch.call_args_list],
                         [lookup, lookup, (ORIGIN + EVALUATE, False)])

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


class Historical(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(self.tmp), clear=True))
        self.enterContext(google())
        self.kit = Kit(self, self.tmp)
        self.provider = fixture()
        self.detector = None
        self.enterContext(patch("guard.http.configured", side_effect=lambda **_: Guard(
            self.provider, Policy.from_env(), self.detector)))

    def prepare(self, caller=None, **changes):
        status, item = post("prepare_exception", caller, **{**REQUEST, **changes})
        self.assertEqual((status, item.get("status")), (200, "pending"))
        self.assertEqual(set(item), {"status", "request_id", "expires_at", "user_code", "verification_uri", "interval"})
        self.assertEqual(item["verification_uri"], ORIGIN + "/")
        self.assertRegex(item["user_code"], "^[A-Z2-9]{4}-[A-Z2-9]{4}$")
        return item

    def decide(self, item, allow=True, azure=False):
        self.kit.decide(item["user_code"], allow, azure=azure)
        return dict(request_id=item["request_id"])

    def event(self, logs, stage, outcome, code, kit_code=None):
        record, = logs.records
        self.assertEqual(record.levelname, "WARNING")
        self.assertIsNone(record.exc_info)
        self.assertIsNone(record.stack_info)
        line = record.getMessage()
        self.assertEqual(line.splitlines(), [line])
        data = json.loads(line)
        timings = {name: data.pop(name) for name in
                   ("duration_ms", "quota_ms", "store_ms", "identity_ms", "poll_ms", "reevaluate_ms",
                    "first_ms", "retry_ms")}
        self.assertIs(type(timings["duration_ms"]), int)
        for value in timings.values():
            if value is not None:
                self.assertIs(type(value), int)
                self.assertTrue(0 <= value <= timings["duration_ms"])
        timings.update({name: data.pop(name) for name in ("attempts", "reused", "first_phase", "first_outcome",
                                                          "retry_phase", "retry_outcome", "recovered",
                                                          "reevaluate_phase", "reevaluate_reused")})
        if timings["reevaluate_ms"] is None:
            self.assertIsNone(timings["reevaluate_phase"])
            self.assertIsNone(timings["reevaluate_reused"])
        self.assertEqual(data, dict(event="approval.status", component="guard", stage=stage,
                                    outcome=outcome, http_status=code, kit_http_status=kit_code))
        return timings

    def test_prepare_requires_a_caller_and_status_accepts_only_a_request_id(self):
        self.assertEqual(dispatch("prepare_exception", json.dumps(REQUEST).encode())[0], 404)
        for raw in (b"[]", b"{}", b'{"request_id":1}', b'{"request_id":"short"}',
                    json.dumps(dict(request_id="a" * 32, owner="other")).encode()):
            self.assertEqual(dispatch("exception_status", raw, local_id="synthetic")[0], 400)
        self.kit.fetch.assert_not_called()
        self.assertFalse(self.provider.calls)

    def test_status_distinguishes_transport_http_and_invalid_task_without_logging_inputs(self):
        item = self.prepare()
        key = dict(request_id=item["request_id"])
        private = ORIGIN + "/" + item["request_id"] + "\n" + item["user_code"] + self.kit.token + REQUEST["subject"]
        with patch("time.time", return_value=int(time.time())) as clock:
            for fault, count, stage, reason, observed, code in (
                (TimeoutError(private), 2, "poll", "timeout", None, 503),
                (URLError(TimeoutError(private)), 1, "poll", "timeout", None, 503),
                (ConnectionResetError(private), 2, "poll", "transport", None, 503),
                (ssl.SSLEOFError(private), 2, "poll", "transport", None, 503),
                (socket.gaierror(private), 1, "poll", "transport", None, 503),
                (OSError(errno.ENETUNREACH, private), 1, "poll", "transport", None, 503),
                (OSError(errno.EACCES, private), 1, "poll", "transport", None, 404),
                (http_reply(200, b"{", b"Content-Type: application/json\r\nContent-Length: 10\r\n"),
                 1, "poll", "transport", None, 503),
                (ssl.SSLCertVerificationError(private), 1, "poll", "transport", None, 404),
                (http_reply(403, private.encode()), 1, "poll", "http_error", 403, 404),
                (http_reply(404, private.encode()), 1, "poll", "http_error", 404, 404),
                (http_reply(503, private.encode()), 1, "poll", "http_error", 503, 404),
                (http_reply(200, b"not json"), 1, "poll", "rejected", None, 404),
                (http_reply(200, b'{"task":{"status":"pending"}}'), 1, "check", "rejected", 200, 404),
            ):
                self.kit.fetch.reset_mock()
                self.kit.fetch.side_effect = [fault] * count
                with self.subTest(reason=reason, count=count), self.assertLogs("guard.approval") as logs:
                    message = "approval_poll_unavailable" if code == 503 else "Request unavailable. No access granted."
                    self.assertEqual(post("exception_status", **key), (code, {"error": message}))
                    self.assertEqual(self.kit.fetch.call_count, count)
                timing = self.event(logs, stage, reason, code, observed)
                self.assertEqual(timing["attempts"], count)
                self.assertIs(timing["recovered"], False)
                self.assertIsNotNone(timing["first_ms"])
                self.assertEqual(timing["retry_ms"] is not None, count == 2)
                self.assertIsNone(timing["reevaluate_ms"])
                for value in (ORIGIN, item["user_code"], item["request_id"], self.kit.token, REQUEST["subject"]):
                    self.assertNotIn(value, str(logs.output))
                clock.return_value += item["interval"]
        self.assertFalse(self.provider.calls)

    def test_lost_submission_response_does_not_repeat_either_post(self):
        def send(request, timeout):
            response = self.kit.app.test_client().open(request.full_url, method=request.get_method(),
                                                       data=request.data, headers=request.header_items())
            if request.full_url == ORIGIN + REQUESTS:
                self.assertEqual(response.status_code, 202)
                raise TimeoutError()
            return http_reply(response.status_code, response.data)

        self.kit.fetch.side_effect = fetch
        with patch("urllib.request.OpenerDirector.open", side_effect=send) as outgoing:
            self.assertEqual(post("prepare_exception", **REQUEST),
                             (404, {"error": "Request unavailable. No access granted."}))
        self.assertEqual([(c.args[0].get_method(), c.args[0].full_url) for c in outgoing.call_args_list],
                         [("POST", ORIGIN + EVALUATE), ("POST", ORIGIN + REQUESTS)])
        self.assertFalse(self.provider.calls)

    def test_no_retry_at_expiry(self):
        self.kit.enroll()
        with patch("time.time", return_value=int(time.time())) as clock:
            key = dict(request_id=self.prepare()["request_id"])

            def expired(*args, **kwargs):
                clock.return_value += 300
                raise TimeoutError()

            self.kit.fetch.reset_mock()
            self.kit.fetch.side_effect = expired
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key), (503, {"error": "approval_poll_unavailable"}))
            self.assertEqual(self.event(logs, "poll", "timeout", 503)["attempts"], 1)
            self.assertEqual(post("exception_status", **key), (200, {"status": "expired"}))
            self.kit.fetch.assert_called_once()
        self.assertFalse(self.provider.calls)

    def test_only_transient_final_exchange_failures_report_unavailability_without_consuming(self):
        item = self.prepare()
        key = self.decide(item)
        api = client(azure=False)
        snapshot = api.trust.store.read(api.key)["evaluation"]
        private = ORIGIN + "/" + item["request_id"] + "\n" + item["user_code"] + self.kit.token + REQUEST["subject"]
        faults = [
            (TimeoutError(private), 503, "timeout", "headers"),
            (ConnectionResetError(private), 503, "transport", "headers"),
            (ssl.SSLEOFError(private), 503, "transport", "headers"),
            (ssl.SSLZeroReturnError(private), 503, "transport", "headers"),
            (http_reply(200, b'{"decision":', b"Content-Type: application/json\r\nContent-Length: 80\r\n"),
             503, "transport", "body"),
            (ssl.SSLCertVerificationError(private), 404, "transport", "headers"),
            (ssl.SSLError(private), 404, "transport", "headers"),
            (http_reply(200, b'{"decision":false,"decision":true}'), 404, "rejected", "json"),
            (http_reply(200, b" " * 65537), 404, "rejected", "body"),
        ]
        for upstream, expected in ((307, 404), (403, 404), (404, 404), (409, 409), (429, 429),
                                   (500, 503), (502, 503), (503, 503), (504, 503)):
            faults.append((http_reply(upstream, private.encode()), expected, "http_error", "headers"))
        with patch("time.time", return_value=int(time.time())) as clock:
            for fault, code, outcome, phase in faults:
                upstream = fault.status if outcome == "http_error" else None
                with self.subTest(upstream=upstream, outcome=outcome, phase=phase):
                    self.kit.lose_evaluation(fault)
                    with self.assertLogs("guard.approval") as logs:
                        status, result = post("exception_status", **key)
                    self.assertEqual(status, code)
                    if code == 503:
                        self.assertEqual(result, {"error": "approval_reevaluation_unavailable"})
                    timing = self.event(logs, "reevaluate", outcome, code, upstream)
                    self.assertEqual((timing["attempts"], timing["reevaluate_phase"], timing["reevaluate_reused"]),
                                     (1, phase, False))
                    for value in (ORIGIN, item["request_id"], item["user_code"], self.kit.token, REQUEST["subject"]):
                        self.assertNotIn(value, str((result, logs.output)))
                    self.assertEqual(api.trust.store.read(api.key)["evaluation"], snapshot)
                    self.assertEqual(post("exception_status", **key)[0], 429)
                    self.assertEqual([c.args[0] for c in self.kit.fetch.call_args_list],
                                     [ORIGIN + REQUESTS + "/" + key["request_id"], ORIGIN + EVALUATE])
                    self.assertFalse(self.provider.calls)
                clock.return_value = api.trust.store.read(api.key)["next_poll"]

    def test_slow_approval_renews_the_reservation_for_one_slow_evaluation(self):
        key = self.decide(self.prepare())
        with patch("time.time", return_value=int(time.time())) as clock, \
                patch("time.monotonic", return_value=time.monotonic()) as elapsed:

            def delayed(*args, **kwargs):
                reply = self.kit.call(*args, **kwargs)
                clock.return_value += 12
                elapsed.return_value += 12
                if kwargs["data"] is not None:
                    self.assertEqual(post("exception_status", **key)[0], 429)
                return reply

            self.kit.fetch.reset_mock()
            self.kit.fetch.side_effect = delayed
            self.assertEqual(post("exception_status", **key)[1]["status"], "completed")
            self.assertEqual(post("exception_status", **key), (200, {"status": "consumed"}))
            self.assertEqual([c.kwargs["data"] is None for c in self.kit.fetch.call_args_list], [True, False])
            self.assertEqual(len(self.provider.calls), 1)

    def test_an_older_get_cannot_take_over_a_newer_poll(self):
        item = self.prepare()
        key = self.decide(item)
        waiting, release = threading.Event(), threading.Event()

        def delay_first(*args, **kwargs):
            reply = self.kit.call(*args, **kwargs)
            if not waiting.is_set():
                waiting.set()
                self.assertTrue(release.wait(5))
            return reply

        self.kit.fetch.reset_mock()
        self.kit.fetch.side_effect = delay_first
        with patch("time.time", return_value=int(time.time())) as clock, ThreadPoolExecutor(1) as worker:
            older = worker.submit(post, "exception_status", **key)
            try:
                self.assertTrue(waiting.wait(3))
                clock.return_value += item["interval"] + 1
                self.assertEqual(post("exception_status", **key)[1]["status"], "completed")
            finally:
                release.set()
            self.assertEqual(older.result()[0], 429)
        self.assertEqual([c.kwargs["data"] is None for c in self.kit.fetch.call_args_list], [True, True, False])
        self.assertEqual(len(self.provider.calls), 1)

    def test_changed_snapshot_or_expired_get_never_sends_the_post(self):
        api = client(azure=False)

        def change_caller(current):
            current["evaluation"]["subject"]["id"] = "other"
            return current

        with patch("time.time", return_value=int(time.time())) as clock:
            for expire in (False, True):
                key = self.decide(self.prepare())

                def delayed(*args, **kwargs):
                    reply = self.kit.call(*args, **kwargs)
                    if expire:
                        clock.return_value += 300
                    else:
                        api.trust.store.update(api.key, change_caller, {})
                    return reply

                self.kit.fetch.reset_mock()
                self.kit.fetch.side_effect = delayed
                self.assertEqual(post("exception_status", **key)[0], 404)
                self.kit.fetch.assert_called_once()
                self.kit.fetch.side_effect = self.kit.call
                clock.return_value += 300
        self.assertFalse(self.provider.calls)

    def test_pending_cannot_outlive_the_local_deadline(self):
        with patch("time.time", return_value=int(time.time())) as clock:
            key = dict(request_id=self.prepare()["request_id"])
            clock.return_value += 299

            def delayed(*args, **kwargs):
                reply = self.kit.call(*args, **kwargs)
                self.assertEqual(reply["task"]["status"], "pending")
                clock.return_value += 1
                return reply

            self.kit.fetch.reset_mock()
            self.kit.fetch.side_effect = delayed
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key), (200, {"status": "expired"}))
            self.event(logs, "total", "expired", 200, 200)
            self.assertEqual(post("exception_status", **key), (200, {"status": "expired"}))
            self.kit.fetch.assert_called_once()
        self.assertFalse(self.provider.calls)

    def test_repeated_polls_reserve_before_identity_and_only_terminal_replay_skips_the_blob_write(self):
        self.env.update(MAIL_APPROVAL_API_RESOURCE="api://00000000-0000-0000-0000-000000000001",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust")
        remote = Blob()
        self.enterContext(patch("guard.quota.managed_identity_token", return_value="synthetic"))
        store = self.enterContext(patch("guard.quota.open_request", side_effect=remote))
        identity = self.enterContext(patch("guard.approval.managed_identity_token", return_value=self.kit.token))
        self.kit.enroll(azure=True)
        with patch("time.time", return_value=int(time.time())) as clock:
            item = self.prepare("caller")
            key = dict(request_id=item["request_id"])

            def poll():
                return post("exception_status", "caller", **key)

            self.kit.fetch.reset_mock()
            for _ in range(12):
                clock.return_value += 6.5
                store.reset_mock()
                with self.assertLogs("guard.approval") as logs:
                    self.assertEqual(poll(), (200, {"status": "pending"}))
                timings = self.event(logs, "total", "pending", 200, 200)
                self.assertIsNotNone(timings["identity_ms"])
                self.assertIsNotNone(timings["poll_ms"])
                self.assertIsNone(timings["reevaluate_ms"])
                self.assertEqual([call.args[0].get_method() for call in store.call_args_list], ["GET", "PUT"])
            self.assertEqual(self.kit.fetch.call_count, 12)
            self.kit.fetch.reset_mock()
            identity.reset_mock()
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(poll()[0], 429)
            self.assertIsNone(self.event(logs, "reserve", "limited", 429)["poll_ms"])
            identity.assert_not_called()
            clock.return_value += 6.5
            identity.side_effect = TimeoutError(self.kit.token)
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(poll()[0], 502)
            self.event(logs, "identity", "timeout", 502)
            self.assertEqual(poll()[0], 429)
            identity.assert_called_once()
            self.kit.fetch.assert_not_called()
            identity.side_effect = None
            self.kit.decide(item["user_code"], azure=True)
            self.assertFalse(self.provider.calls)
            clock.return_value += 6.5
            with patch("guard.approval.LOGGER.warning", side_effect=OSError("private")):
                code, result = poll()
                self.assertEqual((code, result["status"], result["emails"][0]["body"]), (200, "completed", "Order 42"))
            self.assertEqual(self.kit.fetch.call_count, 2)
            store.reset_mock()
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(poll(), (200, {"status": "consumed"}))
            self.assertIsNone(self.event(logs, "total", "consumed", 200)["poll_ms"])
            self.assertEqual([call.args[0].get_method() for call in store.call_args_list], ["GET"])
            self.assertEqual(self.kit.fetch.call_count, 2)
            self.assertEqual(len(self.provider.calls), 1)

    def test_local_terminal_record_cannot_invent_a_wait_or_grant(self):
        item = self.prepare()
        key = self.decide(item, allow=False)
        self.assertEqual(post("exception_status", **key), (200, {"status": "denied"}))
        api = client(azure=False)
        self.kit.fetch.reset_mock()
        for invalid in ("pending", "completed", item["user_code"]):
            api.trust.store.update(api.key, lambda current: dict(current, status=invalid), {})
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key),
                                 (404, {"error": "Request unavailable. No access granted."}))
            self.event(logs, "reserve", "rejected", 404)
        self.kit.fetch.assert_not_called()
        self.assertFalse(self.provider.calls)

    def test_missing_signed_evidence_is_a_verification_failure(self):
        key = self.decide(self.prepare())

        def omit_proof(*args, **kwargs):
            reply = self.kit.call(*args, **kwargs)
            if reply.get("decision") is True:
                del reply["context"]["proof"]
            return reply

        self.kit.fetch.side_effect = omit_proof
        with self.assertLogs("guard.approval") as logs:
            self.assertEqual(post("exception_status", **key)[0], 404)
        self.assertIsNotNone(self.event(logs, "verify", "rejected", 404, 200)["reevaluate_ms"])
        self.assertFalse(self.provider.calls)

    def test_recovery_charges_one_poll_and_still_enforces_the_byte_limit(self):
        item = self.prepare()
        key = dict(request_id=item["request_id"])
        pending = {"status": "pending"}
        size = len(json.dumps(pending).encode())
        self.env.update(MAIL_DAILY_BYTES=str(size), MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
        quota = configured_quota(None)

        def drop_first(*args, **kwargs):
            if self.kit.fetch.call_count % 2:
                raise TimeoutError()
            return self.kit.call(*args, **kwargs)

        self.kit.fetch.reset_mock()
        self.kit.fetch.side_effect = drop_first
        with patch("time.time", return_value=int(time.time())) as clock:
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key), (200, pending))
            event = self.event(logs, "total", "pending", 200, 200)
            self.assertEqual((event["first_outcome"], event["retry_outcome"], event["recovered"]),
                             ("timeout", "ok", True))
            self.assertEqual(quota.store.read(quota.key), dict(operations=1, messages=0, bytes=size))
            clock.return_value += item["interval"]
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key)[0], 429)
            event = self.event(logs, "quota", "limited", 429, 200)
            self.assertEqual((event["retry_outcome"], event["recovered"]), ("ok", False))
        self.assertEqual(quota.store.read(quota.key), dict(operations=2, messages=0, bytes=size))
        self.assertEqual(self.kit.fetch.call_count, 4)
        self.assertFalse(self.provider.calls)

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
        self.env.update(MAIL_DAILY_MESSAGES="1", MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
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
        quota = configured_quota(None)
        self.assertEqual(quota.store.read(quota.key)["messages"], 0)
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
                patch("jwt.PyJWKClient.fetch_data", return_value=issuer.jwks()), \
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
            with self.kit.dropped_poll(self, key), self.assertLogs("guard.approval") as logs, \
                    ThreadPoolExecutor(4) as pool:
                outcomes = list(pool.map(lambda _: post("exception_status", "FIRST", **key), range(8)))
            self.assertEqual(sum("emails" in payload for _, payload in outcomes), 1)
            self.assertEqual(sum(status == 429 or payload == {"status": "consumed"} for status, payload in outcomes), 7)
            events = [json.loads(record.getMessage()) for record in logs.records]
            self.assertEqual(len(events), 8)
            self.assertEqual([e["outcome"] for e in events if e["reevaluate_ms"] is not None], ["completed"])
            self.assertEqual([e["outcome"] for e in events if e["recovered"]], ["completed"])
            for value in (item["request_id"], item["user_code"], token, REQUEST["subject"], "Order 42"):
                self.assertNotIn(value, str(logs.output))
            self.assertEqual(post("exception_status", "first", **key), (200, {"status": "consumed"}))
            self.assertEqual(post("exception_status", "second", **key)[0], 404)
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
            with patch.dict(self.env, MAIL_EXCEPTIONS="false"), self.assertNoLogs("guard.approval"):
                self.assertEqual(post("exception_status", **key)[0], 404)
            replies = list(pool.map(lambda _: post("exception_status", **key), range(12)))
        self.assertEqual(sum("emails" in data for _, data in replies), 1)
        self.assertEqual(sum(code == 429 or data == {"status": "consumed"} for code, data in replies), 11)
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

    def test_consumed_gmail_search_never_replays_and_distinguishes_empty_from_provider_failure(self):
        self.env.update(MAIL_BACKEND="gmail", GMAIL_GATEWAY_MCP_URL="https://gateway.example.org/mcp")
        self.enterContext(patch("guard.http.configured", configured))
        empty = {"structuredContent": {"Emails": []}}
        completed = 200, dict(status="completed", count=0, withheld=0, emails=[])
        failure = 502, {"error": "Mail service unavailable."}
        limited = {"isError": True, "content": [{"text": "Too many requests"}]}
        with patch("guard.gmail.time.sleep") as sleep:
            for reply, expected in ((empty, completed), (TimeoutError("private"), failure), (limited, failure)):
                with self.subTest(reply=reply):
                    key = self.decide(self.prepare())
                    with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, reply]) as send:
                        self.assertEqual(post("exception_status", **key), expected)
                        self.assertEqual(post("exception_status", **key), (200, {"status": "consumed"}))
                    self.assertEqual([c.args[0] for c in send.call_args_list],
                                     ["initialize", "notifications/initialized", "tools/call"])
                    self.assertEqual(send.call_args.args[1]["name"], "gmail_SearchEmails")
            sleep.assert_not_called()
        # A separate, ordinary search retains its existing gateway recovery.
        with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, TimeoutError(), {}, None, empty]):
            self.assertEqual(post("search")[0], 200)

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
        with self.assertLogs("guard.approval") as logs:
            self.assertEqual(post("exception_status", **key)[0], 429)
        event = json.loads(logs.records[0].getMessage())
        self.assertEqual((event["stage"], event["outcome"], event["kit_http_status"]), ("quota", "limited", 200))
        self.assertEqual(post("exception_status", **key)[1], {"status": "consumed"})
