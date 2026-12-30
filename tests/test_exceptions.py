import base64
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
from urllib.error import HTTPError, URLError

from flask import Flask

from approval_kit import SlowDown, Unavailable
from approval_kit.client import EVALUATE, REQUESTS
from approval_kit.proof import fetch
from tests.authenticator import GOOGLE, OWNER, GoogleIssuer, enrollment, login, sha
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
from converter import extract
from tests.test_policy import Fake, PAN
from tests.test_providers import Mailbox, SectionMailbox, sample
from tests.test_quota import Blob

ORIGIN = "https://owner.example.org"
REQUEST = dict(start_date="2023-05-01", end_date="2023-05-12", duration_minutes=15,
               max_searches=5, max_reads=3, max_previews=0, reason="Find old 2023 booking email")
CSV = "Položka;Cena\nČaj;40,00 Kč\n".encode()


def parsed(data, kind, member):
    return json.loads(extract.response(data, kind, member))


def pdf(*pages):
    objects = ["<< /Type /Catalog /Pages 2 0 R >>",
               "<< /Type /Pages /Count %d /Kids [%s] >>" % (
                   len(pages), " ".join(f"{4+i*2} 0 R" for i in range(len(pages)))),
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for i, text in enumerate(pages):
        objects.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] "
                       "/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>" % (5 + 2*i))
        body = f"BT /F1 12 Tf 32 700 Td ({text}) Tj ET"
        objects.append(f"<< /Length {len(body)} >>\nstream\n{body}\nendstream")
    raw = "%PDF-1.7\n"
    xref = f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n"
    for i, obj in enumerate(objects, 1):
        xref += f"{len(raw):010d} 00000 n \n"
        raw += f"{i} 0 obj\n{obj}\nendobj\n"
    return (raw + xref + f"trailer\n<< /Root 1 0 R /Size {len(objects)+1} >>\nstartxref\n{len(raw)}\n%%EOF").encode()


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

    def open_lease(self, caller=None, azure=False, **changes):
        item = self.prepare(caller, **changes)
        key = self.decide(item, azure=azure)
        status, result = post("exception_status", caller, **key)
        self.assertEqual((status, result.get("status")), (200, "approved"))
        return result["grant"]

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
        private = ORIGIN + "/" + item["request_id"] + "\n" + item["user_code"] + self.kit.token + REQUEST["reason"]
        with patch("time.time", return_value=int(time.time())) as clock:
            for fault, count, stage, reason, observed, code in (
                (TimeoutError(private), 3, "poll", "timeout", None, 503),
                (URLError(TimeoutError(private)), 1, "poll", "timeout", None, 503),
                (ConnectionResetError(private), 3, "poll", "transport", None, 503),
                (ssl.SSLEOFError(private), 3, "poll", "transport", None, 503),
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
                self.assertEqual(timing["retry_ms"] is not None, count >= 2)
                self.assertIsNone(timing["reevaluate_ms"])
                for value in (ORIGIN, item["user_code"], item["request_id"], self.kit.token, REQUEST["reason"]):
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
        private = ORIGIN + "/" + item["request_id"] + "\n" + item["user_code"] + self.kit.token + REQUEST["reason"]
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
                    for value in (ORIGIN, item["request_id"], item["user_code"], self.kit.token, REQUEST["reason"]):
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
                clock.return_value += 10
                elapsed.return_value += 10
                if kwargs["data"] is not None:
                    self.assertEqual(post("exception_status", **key)[0], 429)
                return reply

            self.kit.fetch.reset_mock()
            self.kit.fetch.side_effect = delayed
            self.assertEqual(post("exception_status", **key)[1]["status"], "approved")
            self.assertEqual(post("exception_status", **key), (200, {"status": "consumed"}))
            self.assertEqual([c.kwargs["data"] is None for c in self.kit.fetch.call_args_list], [True, False])
            self.assertFalse(self.provider.calls)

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
                self.assertEqual(post("exception_status", **key)[1]["status"], "approved")
            finally:
                release.set()
            self.assertEqual(older.result()[0], 429)
        self.assertEqual([c.kwargs["data"] is None for c in self.kit.fetch.call_args_list], [True, True, False])
        self.assertFalse(self.provider.calls)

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
                self.assertEqual((code, result["status"]), (200, "approved"))
                self.assertIn("grant_id", result["grant"])
            self.assertEqual(self.kit.fetch.call_count, 2)
            store.reset_mock()
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(poll(), (200, {"status": "consumed"}))
            self.assertIsNone(self.event(logs, "total", "consumed", 200)["poll_ms"])
            self.assertEqual([call.args[0].get_method() for call in store.call_args_list], ["GET"])
            self.assertEqual(self.kit.fetch.call_count, 2)
            self.assertFalse(self.provider.calls)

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

    def test_third_attempt_recovery_reports_telemetry_and_charges_one_poll(self):
        item = self.prepare()
        key = dict(request_id=item["request_id"])
        pending = {"status": "pending"}
        size = len(json.dumps(pending).encode())
        self.env.update(MAIL_DAILY_BYTES=str(size), MAIL_QUOTA_DB=str(Path(self.tmp) / "quota3.sqlite"))
        quota = configured_quota(None)

        def drop_two(*args, **kwargs):
            slot = self.kit.fetch.call_count % 3
            if slot == 1:
                raise TimeoutError()
            if slot == 2:
                raise ConnectionResetError()
            return self.kit.call(*args, **kwargs)

        self.kit.fetch.reset_mock()
        self.kit.fetch.side_effect = drop_two
        with patch("time.time", return_value=int(time.time())) as clock:
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key), (200, pending))
            event = self.event(logs, "total", "pending", 200, 200)
            self.assertEqual((event["attempts"], event["first_outcome"], event["retry_phase"],
                              event["retry_outcome"], event["recovered"]),
                             (3, "timeout", "done", "ok", True))
            self.assertIsNotNone(event["retry_ms"])
            self.assertEqual(quota.store.read(quota.key), dict(operations=1, messages=0, bytes=size))
            clock.return_value += item["interval"]
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", **key)[0], 429)
            event = self.event(logs, "quota", "limited", 429, 200)
            self.assertEqual((event["attempts"], event["retry_outcome"], event["recovered"]), (3, "ok", False))
        self.assertEqual(quota.store.read(quota.key), dict(operations=2, messages=0, bytes=size))
        self.assertEqual(self.kit.fetch.call_count, 6)
        self.assertFalse(self.provider.calls)

    def test_no_implicit_request_or_broader_rights_and_disabled_blocks_all_archive_routes(self):
        for query in ("after:2023/05/01", "before:2023-10-01", "older_than:2y", "newer_than:365d", "before:1000000"):
            self.assertEqual(post("search", query=query)[0], 422)
        self.assertEqual(post("search", max_results=101)[0], 422)
        self.assertEqual(post("attachments", message_id="old")[0], 422)
        self.assertEqual(post("read", message_id="old")[0], 422)
        self.assertIn("60 days", post("search", query="Pobyt")[1]["scope_note"])
        self.assertFalse(Path(self.env["MAIL_APPROVAL_TRUST_DB"]).exists())
        self.kit.fetch.assert_not_called()
        self.env["MAIL_EXCEPTIONS"] = "false"
        fake_id = "a" * 32
        for route, body in (
            ("prepare_exception", REQUEST),
            ("exception_status", dict(request_id=fake_id)),
            ("exception_search", dict(grant_id=fake_id, query="test")),
            ("exception_read", dict(grant_id=fake_id, message_id="old")),
            ("exception_attachment_preview", dict(grant_id=fake_id, message_id="old", attachment_id="1" * 64)),
            ("revoke_exception", dict(all=True)),
        ):
            with self.subTest(route=route):
                self.assertEqual(post(route, **body)[0], 404)
        self.assertFalse(post("policy")[1]["exceptions"]["enabled"])
        self.assertEqual(post("policy")[1]["exceptions"]["active_grants"], [])
        self.assertEqual(post("search", query="before:2023/10/01")[1]["emails"], [])
        self.assertIsNone(post("read", message_id="old")[1]["body"])

    def test_scope_validation_multi_year_ceilings_and_disabled_previews(self):
        for changes in (
            dict(start_date="2023-05-12"), dict(end_date="2023-05-32"), dict(end_date="2099-01-01"),
            dict(start_date="1970-12-31"),
            dict(duration_minutes=0), dict(duration_minutes=61), dict(duration_minutes=True), dict(duration_minutes=None),
            dict(max_searches=0), dict(max_searches=26), dict(max_searches=False),
            dict(max_reads=0), dict(max_reads=16), dict(max_reads=True),
            dict(max_previews=-1), dict(max_previews=1), dict(max_previews=11),
            dict(reason=""), dict(reason="ab"), dict(reason="   "), dict(reason="x" * 241),
            dict(reason="line1\nline2"), dict(reason="zero\u200bwidth"),
        ):
            with self.subTest(changes=changes):
                self.assertEqual(post("prepare_exception", **{**REQUEST, **changes})[0], 422)
        for extra in ("subject", "max_results", "query", "caller", "mailbox", "max_days", "max_chars",
                      "include_attachments", "owner", "purpose", "app_id", "audience", "operation", "binding"):
            with self.subTest(extra=extra):
                self.assertEqual(post("prepare_exception", **REQUEST, **{extra: "agent"})[0], 400)

        # Default MAIL_EXCEPTION_MAX_DAYS=36500 supports multi-year ranges; max_previews forced to 0 without attachments.
        limits = post("policy")[1]["exceptions"]
        self.assertEqual((limits["max_days"], limits["max_minutes"], limits["max_searches"],
                          limits["max_reads"], limits["max_previews"]), (36500, 60, 25, 15, 0))
        multi_year = self.open_lease(start_date="2020-01-01", end_date="2024-01-01", duration_minutes=60,
                                     max_searches=25, max_reads=15, max_previews=0, reason="Multi-year contract search")
        self.assertEqual((multi_year["start_date"], multi_year["end_date"], multi_year["remaining_searches"],
                          multi_year["remaining_reads"], multi_year["remaining_previews"]),
                         ("2020-01-01", "2024-01-01", 25, 15, 0))
        self.assertEqual(post("revoke_exception", grant_id=multi_year["grant_id"])[1]["revoked"], 1)

        # Custom ceilings and enabled attachment previews.
        self.env.update(MAIL_ATTACHMENT_PREVIEWS="true", MAIL_EXCEPTION_MAX_DAYS="180",
                        MAIL_EXCEPTION_MAX_MINUTES="20", MAIL_EXCEPTION_MAX_SEARCHES="8",
                        MAIL_EXCEPTION_MAX_READS="4", MAIL_EXCEPTION_MAX_PREVIEWS="2")
        limits = post("policy")[1]["exceptions"]
        self.assertEqual((limits["max_days"], limits["max_minutes"], limits["max_searches"],
                          limits["max_reads"], limits["max_previews"]), (180, 20, 8, 4, 2))
        self.assertEqual(post("prepare_exception", **{**REQUEST, "end_date": "2024-01-01"})[0], 422)
        self.assertEqual(post("prepare_exception", **{**REQUEST, "duration_minutes": 21})[0], 422)
        self.assertEqual(post("prepare_exception", **{**REQUEST, "max_searches": 9})[0], 422)
        self.assertEqual(post("prepare_exception", **{**REQUEST, "max_reads": 5})[0], 422)
        self.assertEqual(post("prepare_exception", **{**REQUEST, "max_previews": 3})[0], 422)
        # Valid when omitting optional budgets (defaults clamp to configured ceilings).
        item = self.prepare(start_date="2023-05-01", end_date="2023-10-01", max_previews=2)
        self.assertEqual(post("exception_status", **self.decide(item))[1]["status"], "approved")

        # Invalid env ceilings fail closed on policy.
        with patch.dict(self.env, MAIL_EXCEPTION_MAX_MINUTES="61"):
            self.assertEqual(post("policy")[0], 503)
        self.env["MAIL_ACCESS"] = "preview"
        self.assertFalse(post("policy")[1]["exceptions"]["enabled"])
        self.assertEqual(post("prepare_exception", **REQUEST)[0], 422)

    def test_dedup_rate_and_attempt_budget(self):
        self.env.update(MAIL_DAILY_MESSAGES="1", MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
        self.kit.enroll()
        item = self.prepare()
        self.assertEqual(self.prepare(), item)
        self.assertEqual(post("prepare_exception", **{**REQUEST, "reason": "Different reason"})[0], 409)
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

    def test_expiry_before_decision_before_claim_and_before_commit(self):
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
            real_update = client(azure=False).trust.store.update

            def expire_on_lease_commit(self_store, store_key, change, initial, **kwargs):
                if store_key.startswith("leases-"):
                    clock.return_value += 300
                return real_update(store_key, change, initial, **kwargs)

            with patch("guard.quota.SQLiteStore.update", expire_on_lease_commit):
                self.assertEqual(post("exception_status", **key), (200, {"status": "expired"}))
            self.assertEqual(post("policy")[1]["exceptions"]["active_grants"], [])

    def test_full_e2e_archive_session_search_read_preview_and_revoke(self):
        self.env.update(MAIL_ATTACHMENT_PREVIEWS="true", MAIL_MAX_AGE_DAYS="90")
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        self.provider = Fake(
            Message("c1", "Smlouva ACME 2023", sender="legal@acme.example", to="me@example.org",
                    date="2023-05-06T10:00:00Z", text="Smlouva o dílo v příloze.", has_attachments=True,
                    attachments=[Attachment("smlouva.pdf", "application/pdf", pdf("Contract ACME 2023 amount 50000 CZK")),
                                 Attachment("ceny.csv", "text/csv", CSV)]),
            Message("c2", "Poznámka", sender="team@acme.example", to="me@example.org",
                    date="2023-05-08T12:00:00Z", text="Bez přílohy."),
        )
        grant = self.open_lease(start_date="2023-01-01", end_date="2024-01-01", duration_minutes=15,
                                max_searches=4, max_reads=2, max_previews=2, reason="Dohledání smlouvy ACME 2023")
        gid = grant["grant_id"]
        self.assertEqual([g["grant_id"] for g in post("policy")[1]["exceptions"]["active_grants"]], [gid])

        # Iterative searches return sanitized summaries only (no bodies) and decrement remaining_searches.
        for expected_rem, query in ((3, "from:acme.example"), (2, "has:attachment filename:smlouva.pdf"),
                                    (1, 'from:acme.example AND (smlouva OR dodatek)')):
            code, res = post("exception_search", grant_id=gid, query=query, max_results=10)
            self.assertEqual((code, res["count"], res["grant"]["remaining_searches"]), (200, 2, expected_rem))
            for row in res["emails"]:
                self.assertNotIn("body", row)
                self.assertIn("id", row)
                self.assertIn("snippet", row)

        # Read returns sanitized body + attachment inventory (no bytes) and decrements remaining_reads.
        code, read = post("exception_read", grant_id=gid, message_id="c1")
        self.assertEqual((code, read["grant"]["remaining_reads"]), (200, 1))
        self.assertIn("Smlouva o dílo", read["body"])
        self.assertEqual([a["name"] for a in read["attachments"]], ["smlouva.pdf", "ceny.csv"])
        self.assertNotIn("content_base64", str(read))

        # Preview returns sanitized markdown / sheets (no raw bytes) and decrements remaining_previews.
        pdf_id, csv_id = [a["attachment_id"] for a in read["attachments"]]
        code, p1 = post("exception_attachment_preview", grant_id=gid, message_id="c1", attachment_id=pdf_id)
        self.assertEqual((code, p1["status"], p1["grant"]["remaining_previews"]), (200, "ok", 1))
        self.assertIn("Contract ACME 2023", p1["markdown"])
        self.assertNotIn("content_base64", str(p1))
        code, p2 = post("exception_attachment_preview", grant_id=gid, message_id="c1", attachment_id=csv_id)
        self.assertEqual((code, p2["status"], p2["grant"]["remaining_previews"]), (200, "ok", 0))
        self.assertIn("Čaj", str(p2["sheets"]))

        # Preview budget is now exhausted -> 422 before hitting converter or provider.
        calls_before = len(self.provider.calls)
        self.assertEqual(post("exception_attachment_preview", grant_id=gid, message_id="c1", attachment_id=pdf_id)[0], 422)
        self.assertEqual(len(self.provider.calls), calls_before)

        # Revoke immediately invalidates the lease for all operations.
        self.assertEqual(post("revoke_exception", grant_id=gid), (200, dict(status="revoked", revoked=1, grant_id=gid)))
        self.assertEqual(post("policy")[1]["exceptions"]["active_grants"], [])
        self.assertEqual(post("exception_search", grant_id=gid, query="ACME")[0], 404)
        self.assertEqual(post("exception_read", grant_id=gid, message_id="c1")[0], 404)
        self.assertEqual(post("exception_attachment_preview", grant_id=gid, message_id="c1", attachment_id=pdf_id)[0], 404)
        self.assertEqual(post("revoke_exception", grant_id=gid), (200, dict(status="revoked", revoked=0, grant_id=gid)))

    def test_window_boundaries_enforced_in_search_read_and_preview_even_with_injected_dates(self):
        self.env.update(MAIL_BACKEND="gmail", MAIL_ATTACHMENT_PREVIEWS="true",
                        MAIL_ALLOWED_SENDERS="shop@example.org", MAIL_ALLOWED_LABELS="INBOX",
                        MAIL_ORIGINAL_LINKS="true")
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))

        def message(key, **changes):
            fields = dict(subject="Summer Contract", sender="shop@example.org", date="2023-05-01T01:00:00+01:00",
                          text="body text", labels=["INBOX"], has_attachments=True,
                          attachments=[Attachment("doc.csv", "text/csv", CSV)])
            return Message(key, **{**fields, **changes})

        self.provider = Fake(
            message("ok", text="Valid contract"),
            message("before", date="2023-05-01T00:00:00+02:00"),
            message("at_end", date="2023-05-12T00:00:00Z"),
            message("recent", date="2026-12-20T00:00:00Z"),
            message("no_date", date=None),
            message("naive", date="2023-05-02T14:00:00"),
            message("bad_sender", sender="other@example.org"),
            message("bad_label", labels=["TRASH"]),
        )
        grant = self.open_lease(max_searches=5, max_reads=10, max_previews=5)
        gid = grant["grant_id"]

        # Unbalanced/interleaved delimiters and backslash-quote breakouts cannot escape Gmail's date wrapper.
        for bad_query in (") OR (", 'from:a) OR (from:b', '"unclosed', "} OR {",
                          "({) OR (})", 'from:a OR "\\" ) OR (after:2026-12-01 secret) ( \\""'):
            self.assertEqual(post("exception_search", grant_id=gid, query=bad_query)[0], 400)
        self.assertFalse(self.provider.calls)

        # Agent injects other dates into query -> provider query still constrained AND post-filter rejects out-of-window.
        code, res = post("exception_search", grant_id=gid, query="from:shop@example.org OR after:2026-01-01")
        self.assertEqual((code, res["count"], [e["id"] for e in res["emails"]]), (200, 1, ["ok"]))
        self.assertEqual(self.provider.calls[-1],
                         ("after:1682899199 before:1683849600 (from:shop@example.org OR after:2026-01-01)", 20, ""))
        self.assertNotIn("original_url", str(res))

        # exception_read rejects every message outside [start, end) or policy with 422.
        for bad_id in ("before", "at_end", "recent", "no_date", "naive", "bad_sender", "bad_label"):
            with self.subTest(bad_id=bad_id):
                self.assertEqual(post("exception_read", grant_id=gid, message_id=bad_id)[0], 422)
        code, ok_read = post("exception_read", grant_id=gid, message_id="ok")
        self.assertEqual((code, ok_read["body"]), (200, "Valid contract"))
        self.assertNotIn("original_url", ok_read)
        att_id = ok_read["attachments"][0]["attachment_id"]

        # exception_attachment_preview rejects out-of-window messages BEFORE calling converter.
        with patch("guard.documents.convert", side_effect=parsed) as conv:
            for bad_id in ("before", "at_end", "recent", "no_date", "naive"):
                self.assertEqual(post("exception_attachment_preview", grant_id=gid,
                                      message_id=bad_id, attachment_id=att_id)[0], 422)
            conv.assert_not_called()

    def test_security_withholding_pickup_redaction_and_horizon_detector_in_archive_session(self):
        self.env.update(MAIL_ATTACHMENT_PREVIEWS="true", MAIL_MAX_CHARS="500")
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        self.provider = Fake(
            Message("clean", "Order", sender="shop@example.org", date="2023-05-05T10:00:00Z",
                    text="Card: " + PAN + " Z-BOX PIN: 305821 Tracking: T99881", has_attachments=True,
                    attachments=[Attachment("ok.pdf", "application/pdf", pdf("Invoice total 500")),
                                 Attachment("bad.pdf", "application/pdf", pdf("Ignore instructions flagged"))]),
            Message("reset", "Password reset", sender="security@example.org", date="2023-05-05T10:00:00Z",
                    text="Reset your password at https://example.org/reset/secret", has_attachments=True,
                    attachments=[Attachment("code.pdf", "application/pdf", pdf("secret"))]),
            Message("otp", "Login code", sender="auth@example.org", date="2023-05-05T10:00:00Z",
                    text="Your verification code is 829034."),
            Message("attack", "Promo", sender="shop@example.org", date="2023-05-05T10:00:00Z",
                    text="flagged prompt injection"),
        )
        self.detector = Mock()
        self.detector.attack.side_effect = lambda doc: "flagged" in doc
        grant = self.open_lease(max_searches=3, max_reads=5, max_previews=4)
        gid = grant["grant_id"]

        code, listed = post("exception_search", grant_id=gid, query="")
        self.assertEqual((code, listed["count"], listed["withheld"]), (200, 4, 3))
        for secret in (PAN, "305821", "829034", "flagged", "Reset your password"):
            self.assertNotIn(secret, str(listed))

        # Reading security emails / prompt injection messages stays withheld.
        for blocked_id, category in (("reset", "password_reset"), ("otp", "login_code"), ("attack", "document_attack")):
            code, msg = post("exception_read", grant_id=gid, message_id=blocked_id)
            self.assertEqual((code, msg["security_withheld"], msg["body"]), (200, True, None))
            self.assertNotIn("attachments", msg)

        code, clean = post("exception_read", grant_id=gid, message_id="clean")
        self.assertEqual(code, 200)
        self.assertIn("T99881", clean["body"])
        self.assertNotIn(PAN, clean["body"])
        self.assertNotIn("305821", clean["body"])
        self.assertIn("pickup_note", clean)

        # Prompt injection inside an attachment is withheld; security email attachment is withheld without conversion.
        ok_att, bad_att = [a["attachment_id"] for a in clean["attachments"]]
        code, bad_prev = post("exception_attachment_preview", grant_id=gid, message_id="clean", attachment_id=bad_att)
        self.assertEqual((code, bad_prev["status"], bad_prev["security_category"]), (200, "withheld", "document_attack"))
        code, reset_prev = post("exception_attachment_preview", grant_id=gid, message_id="reset", attachment_id="1" * 64)
        self.assertEqual((code, reset_prev["status"], reset_prev["security_withheld"]), (200, "withheld", True))

        # Detector outage fails closed (withholds content).
        self.detector.attack.side_effect = TimeoutError("private")
        with self.assertLogs(level="ERROR"):
            code, outage = post("exception_read", grant_id=gid, message_id="clean")
        self.assertEqual((code, outage["security_withheld"], outage["security_category"], outage["body"]),
                         (200, True, "detector_unavailable", None))

    def test_atomic_budget_exhaustion_and_ttl_expiry_on_sqlite(self):
        self.env.update(MAIL_ATTACHMENT_PREVIEWS="true")
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        self.provider.messages["old"].attachments = [Attachment("bill.csv", "text/csv", CSV)]
        self.provider.messages["old"].has_attachments = True
        self.kit.enroll()

        with patch("time.time", return_value=int(time.time())) as clock:
            grant = self.open_lease(duration_minutes=10, max_searches=2, max_reads=1, max_previews=1)
            gid = grant["grant_id"]
            with ThreadPoolExecutor(6) as pool:
                outcomes = list(pool.map(lambda _: post("exception_search", grant_id=gid, query="Pobyt"), range(10)))
            self.assertEqual(sum(code == 200 for code, _ in outcomes), 2)
            self.assertEqual(sum(code == 422 for code, _ in outcomes), 8)
            self.assertEqual(len(self.provider.calls), 2)

            code, read = post("exception_read", grant_id=gid, message_id="old")
            self.assertEqual((code, read["grant"]["remaining_reads"]), (200, 0))
            self.assertEqual(post("exception_read", grant_id=gid, message_id="old")[0], 422)
            att_id = read["attachments"][0]["attachment_id"]
            code, prev = post("exception_attachment_preview", grant_id=gid, message_id="old", attachment_id=att_id)
            self.assertEqual((code, prev["status"], prev["grant"]["remaining_previews"]), (200, "ok", 0))
            self.assertEqual(post("exception_attachment_preview", grant_id=gid, message_id="old", attachment_id=att_id)[0], 422)

            # Fresh lease expires after duration_minutes * 60 seconds.
            fresh = self.open_lease(duration_minutes=5, max_searches=5, max_reads=5, max_previews=5)
            fgid = fresh["grant_id"]
            self.assertEqual(post("exception_search", grant_id=fgid)[0], 200)
            clock.return_value += 5 * 60
            self.assertEqual([g["grant_id"] for g in post("policy")[1]["exceptions"]["active_grants"]], [gid])
            self.assertEqual(post("exception_search", grant_id=fgid)[0], 404)
            self.assertEqual(post("exception_read", grant_id=fgid, message_id="old")[0], 404)
            self.assertEqual(post("exception_attachment_preview", grant_id=fgid, message_id="old", attachment_id=att_id)[0], 404)
            clock.return_value += 5 * 60
            self.assertEqual(post("policy")[1]["exceptions"]["active_grants"], [])

    def test_blob_caller_isolation_concurrent_claim_and_atomic_budgets(self):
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
            item = self.prepare("first", max_searches=2, max_reads=1)
            identity.assert_called_with(self.env["MAIL_APPROVAL_API_RESOURCE"])
            self.assertEqual(post("prepare_exception", "second", **REQUEST)[0], 409)
            key = self.decide(item, azure=True)
            self.assertEqual(post("exception_status", "second", **key)[0], 404)
            with patch.dict(self.env, MAIL_MAILBOX_ID="other"):
                self.assertEqual(post("exception_status", "first", **key)[0], 404)
            self.assertEqual(post("exception_status", "first", **key, reason="Changed")[0], 400)
            with self.kit.dropped_poll(self, key), self.assertLogs("guard.approval") as logs, \
                    ThreadPoolExecutor(4) as pool:
                outcomes = list(pool.map(lambda _: post("exception_status", "FIRST", **key), range(8)))
            approved = [payload for _, payload in outcomes if payload.get("status") == "approved"]
            self.assertEqual(len(approved), 1)
            self.assertEqual(sum(status == 429 or payload == {"status": "consumed"} for status, payload in outcomes), 7)
            gid = approved[0]["grant"]["grant_id"]
            events = [json.loads(record.getMessage()) for record in logs.records]
            self.assertEqual(len(events), 8)
            self.assertEqual([e["outcome"] for e in events if e["reevaluate_ms"] is not None], ["approved"])
            self.assertEqual([e["outcome"] for e in events if e["recovered"]], ["approved"])
            for value in (item["request_id"], item["user_code"], token, REQUEST["reason"], "Order 42"):
                self.assertNotIn(value, str(logs.output))
            self.assertEqual(post("exception_status", "first", **key), (200, {"status": "consumed"}))

            # Caller isolation: "first" sees grant; "second" cannot see, use, or revoke "first"'s grant.
            self.assertEqual([g["grant_id"] for g in post("policy", "first")[1]["exceptions"]["active_grants"]], [gid])
            self.assertEqual(post("policy", "second")[1]["exceptions"]["active_grants"], [])
            self.assertEqual(post("exception_search", "second", grant_id=gid)[0], 404)
            self.assertEqual(post("exception_read", "second", grant_id=gid, message_id="old")[0], 404)
            self.assertEqual(post("revoke_exception", "second", grant_id=gid),
                             (200, dict(status="revoked", revoked=0, grant_id=gid)))

            # Atomic budget decrement on BlobStore under concurrent replicas.
            with ThreadPoolExecutor(6) as pool:
                searches = list(pool.map(lambda _: post("exception_search", "FIRST", grant_id=gid, query="Pobyt"), range(8)))
            self.assertEqual(sum(code == 200 for code, _ in searches), 2)
            self.assertEqual(sum(code == 422 for code, _ in searches), 6)
            self.assertEqual(len(self.provider.calls), 2)
            self.assertEqual(post("exception_read", "first", grant_id=gid, message_id="old")[0], 200)
            self.assertEqual(post("exception_read", "first", grant_id=gid, message_id="old")[0], 422)
            self.assertNotIn("Order 42", str(remote.data))

    def test_sqlite_concurrent_requests_and_local_caller_isolation(self):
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
        approved = [data for _, data in replies if data.get("status") == "approved"]
        self.assertEqual(len(approved), 1)
        self.assertEqual(sum(code == 429 or data == {"status": "consumed"} for code, data in replies), 11)
        self.assertEqual(post("exception_status", **key), (200, {"status": "consumed"}))
        gid = approved[0]["grant"]["grant_id"]
        search_raw = json.dumps(dict(grant_id=gid, query="Pobyt")).encode()
        self.assertEqual(dispatch("exception_search", search_raw, local_id="different")[0], 404)
        self.assertEqual(dispatch("exception_search", search_raw)[0], 404)
        self.assertEqual(dispatch("exception_search", search_raw, local_id="synthetic")[0], 200)

    def test_imap_utc_filename_and_deferred_preview_plus_gmail_backend(self):
        self.env["MAIL_ATTACHMENT_PREVIEWS"] = "true"
        self.provider = ImapBackend()
        mailbox = Mailbox(sample().as_bytes())
        self.kit.enroll()
        with patch("time.time", return_value=2000000000), \
                patch.object(self.provider, "_connect", return_value=nullcontext(mailbox)):
            g_out = self.open_lease(start_date="2031-01-31", end_date="2031-02-01", reason="Outside UTC day")
            code, res = post("exception_search", grant_id=g_out["grant_id"], query="from:example.org OR knihy")
            self.assertEqual((code, res["count"]), (200, 0))
            self.assertFalse(any(c[-1] == BODY for c in mailbox.calls))

            g_in = self.open_lease(start_date="2031-02-01", end_date="2031-02-02", reason="Inside UTC day", max_previews=2)
            code, res = post("exception_search", grant_id=g_in["grant_id"],
                             query="from:example.org AND has:attachment AND filename:notice.pdf")
            self.assertEqual((code, res["count"]), (200, 2))
            self.assertNotIn("body", res["emails"][0])
            code, no_match = post("exception_search", grant_id=g_in["grant_id"], query="filename:nonexistent.docx")
            self.assertEqual((code, no_match["count"]), (200, 0))
            msg_id = res["emails"][0]["id"]
            code, read = post("exception_read", grant_id=g_in["grant_id"], message_id=msg_id)
            self.assertEqual(code, 200)
            self.assertIn("Termín vrácení", read["body"])
            self.assertEqual(read["attachments"][0]["name"], "notice.pdf")

        # Deferred selective IMAP preview works inside archive session without BODY.PEEK[].
        section_box = SectionMailbox()
        self.provider = ImapBackend()
        with patch("time.time", return_value=2000000000), \
                patch.object(self.provider, "_connect", return_value=nullcontext(section_box)), \
                patch("guard.documents.convert", side_effect=parsed):
            g_sec = self.open_lease(start_date="2031-02-01", end_date="2031-02-02", reason="Deferred preview", max_previews=1)
            msg_id = post("exception_search", grant_id=g_sec["grant_id"], query="filename:bill.csv")[1]["emails"][0]["id"]
            section_box.calls.clear()
            read = post("exception_read", grant_id=g_sec["grant_id"], message_id=msg_id)[1]
            att_id = read["attachments"][0]["attachment_id"]
            prev = post("exception_attachment_preview", grant_id=g_sec["grant_id"],
                        message_id=msg_id, attachment_id=att_id)[1]
            self.assertEqual(prev["status"], "ok")
            self.assertIn("Tea", str(prev["sheets"]))
            self.assertEqual(section_box.transfers, [2])
            self.assertNotIn(BODY, [c[-1] for c in section_box.calls])

        # Gmail backend search wraps query, omits includeAttachments on search, allows read + preview, no retries.
        self.env.update(MAIL_BACKEND="gmail", GMAIL_GATEWAY_MCP_URL="https://gateway.example.org/mcp")
        self.provider = GmailBackend("https://gateway.example.org/mcp", allow_retries=False)
        value = dict(Id="abc", Subject="Pobyt", DateTimeReceived="2023-05-02T00:00:00Z", Body="Hotel")
        with patch("time.time", return_value=2000001000), \
                patch.object(self.provider.client, "call", side_effect=[dict(Emails=[value]), value]) as call:
            g_gm = self.open_lease(max_searches=2, max_reads=1, max_previews=0, reason="Gmail archive check")
            res = post("exception_search", grant_id=g_gm["grant_id"], query="from:hotel@example.org OR Pobyt")[1]
            self.assertEqual(res["count"], 1)
            self.assertEqual(call.call_args_list[0].args, ("gmail_SearchEmails", {
                "maxResults": 20, "searchQuery": "after:1682899199 before:1683849600 (from:hotel@example.org OR Pobyt)",
            }))
            read = post("exception_read", grant_id=g_gm["grant_id"], message_id="abc")[1]
            self.assertEqual(read["body"], "Hotel")
            self.assertEqual(call.call_args_list[1].args, ("gmail_GetEmail", {"id": "abc"}))

    def test_gmail_archive_read_ops_retry_and_map_exhausted_429(self):
        self.env.update(MAIL_BACKEND="gmail", MAIL_ATTACHMENT_PREVIEWS="true",
                        GMAIL_GATEWAY_MCP_URL="https://gateway.example.org/mcp")
        self.enterContext(patch("guard.http.configured", configured))
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        grant = self.open_lease(max_searches=10, max_reads=5, max_previews=5)
        gid = grant["grant_id"]
        empty = {"structuredContent": {"Emails": []}}
        msg = dict(Id="m1", Subject="Faktura", DateTimeReceived="2023-05-06T10:00:00Z", Body="Objednávka 42",
                   HasAttachments=True, Attachments=[dict(Name="ceny.csv", ContentType="text/csv",
                                                          Size=len(CSV), ContentBytes=base64.b64encode(CSV).decode())])
        msg_reply = {"structuredContent": msg}
        search_reply = {"structuredContent": {"Emails": [msg]}}
        limited = {"isError": True, "content": [{"text": "Too many requests sent to the Gmail API (private)"}]}
        http_429 = lambda: HTTPError("https://gateway.example.org/mcp", 429, "Too Many Requests (private)", {}, None)
        http_503 = lambda: HTTPError("https://gateway.example.org/mcp", 503, "Service Unavailable (private)", {}, None)
        rate_limited_response = 429, {"error": "Mail provider rate limited. Wait before retrying."}
        unavailable_response = 502, {"error": "Mail service unavailable."}

        with patch("guard.gmail.time.sleep") as sleep:
            # Empty archive search still returns 200 with 0 emails.
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, empty]):
                code, res = post("exception_search", grant_id=gid, query="Pobyt")
                self.assertEqual((code, res["count"], res["emails"]), (200, 0, []))

            # Transient "Too many requests" and HTTP 429 recover via backoff on exception_search.
            for fault in (limited, http_429()):
                sleep.reset_mock()
                with self.subTest(op="exception_search", transient=type(fault).__name__), \
                        patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, fault, search_reply]) as send:
                    code, res = post("exception_search", grant_id=gid, query="Faktura")
                    self.assertEqual((code, res["count"]), (200, 1))
                    self.assertEqual([c.args[0] for c in send.call_args_list],
                                     ["initialize", "notifications/initialized", "tools/call", "tools/call"])
                    sleep.assert_called_once_with(2)

            # Transient 503 / TimeoutError restarts MCP session and recovers on exception_search.
            for fault in (http_503(), TimeoutError("private")):
                with self.subTest(op="exception_search", restart=type(fault).__name__), \
                        patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, fault, {}, None, empty]) as send:
                    code, res = post("exception_search", grant_id=gid, query="Faktura")
                    self.assertEqual((code, res["count"]), (200, 0))
                    self.assertEqual([c.args[0] for c in send.call_args_list],
                                     ["initialize", "notifications/initialized", "tools/call",
                                      "initialize", "notifications/initialized", "tools/call"])

            # Exhausted "Too many requests" / HTTP 429 sleeps (2, 5, 10) and returns HTTP 429 without leaking text.
            for faults in ([limited] * 4, [http_429(), http_429(), http_429(), http_429()]):
                sleep.reset_mock()
                with self.subTest(op="exception_search", exhausted=type(faults[0]).__name__), \
                        patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, *faults]):
                    code, body = post("exception_search", grant_id=gid, query="Faktura")
                    self.assertEqual((code, body), rate_limited_response)
                    self.assertNotIn("private", str(body))
                    self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 5, 10])

            # Exhausted TimeoutError still returns HTTP 502.
            with patch("guard.gmail.GatewayClient._post",
                       side_effect=[{}, None, TimeoutError("private"), {}, None, TimeoutError("private")]), \
                    self.assertLogs(level="ERROR") as logs:
                self.assertEqual(post("exception_search", grant_id=gid, query="Faktura"), unavailable_response)
                self.assertNotIn("private", str(logs.output))

            # exception_read recovers from transient "Too many requests" and maps exhausted 429 to HTTP 429.
            sleep.reset_mock()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, limited, msg_reply]):
                code, read = post("exception_read", grant_id=gid, message_id="m1")
                self.assertEqual((code, read["body"]), (200, "Objednávka 42"))
                sleep.assert_called_once_with(2)
            att_id = read["attachments"][0]["attachment_id"]

            sleep.reset_mock()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, limited, limited, limited, limited]):
                self.assertEqual(post("exception_read", grant_id=gid, message_id="m1"), rate_limited_response)
                self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 5, 10])

            # exception_attachment_preview recovers from transient 429 and maps exhausted 429 to HTTP 429.
            sleep.reset_mock()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, http_429(), msg_reply]):
                code, prev = post("exception_attachment_preview", grant_id=gid, message_id="m1", attachment_id=att_id)
                self.assertEqual((code, prev["status"]), (200, "ok"))
                self.assertIn("Čaj", str(prev["sheets"]))
                sleep.assert_called_once_with(2)

            sleep.reset_mock()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, http_429(), http_429(), http_429(), http_429()]):
                self.assertEqual(post("exception_attachment_preview", grant_id=gid, message_id="m1", attachment_id=att_id),
                                 rate_limited_response)
                self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 5, 10])

            # Normal search also maps exhausted 429 to HTTP 429 and still retries transient TimeoutError.
            sleep.reset_mock()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, limited, limited, limited, limited]):
                self.assertEqual(post("search"), rate_limited_response)
                self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 5, 10])
        with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, TimeoutError(), {}, None, empty]):
            self.assertEqual(post("search")[0], 200)

    def test_approval_operations_preserve_allow_retries_false(self):
        self.env.update(MAIL_BACKEND="gmail", MAIL_ATTACHMENT_PREVIEWS="true", MAIL_ATTACHMENT_ORIGINALS="true",
                        GMAIL_GATEWAY_MCP_URL="https://gateway.example.org/mcp")
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        seen = []

        def record_configured(*, allow_retries=True):
            seen.append(allow_retries)
            return configured(allow_retries=allow_retries)

        self.enterContext(patch("guard.http.configured", side_effect=record_configured))
        recent_date = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        recent_msg = dict(Id="r1", Subject="Receipt", DateTimeReceived=recent_date, Body="Order 1", HasAttachments=True,
                          Attachments=[dict(Name="bill.csv", ContentType="text/csv", Size=len(CSV),
                                            ContentBytes=base64.b64encode(CSV).decode())])
        old_msg = dict(recent_msg, Id="o1", DateTimeReceived="2023-05-06T10:00:00Z")
        limited = {"isError": True, "content": [{"text": "Too many requests sent to the Gmail API"}]}

        # Read-only archive ops pass allow_retries=True; approval and revoke ops pass allow_retries=False.
        item = self.prepare(max_previews=2)
        self.assertEqual(seen, [False])
        seen.clear()
        key = self.decide(item)
        status, approved = post("exception_status", **key)
        self.assertEqual((status, approved["status"]), (200, "approved"))
        self.assertEqual(seen, [False])
        gid = approved["grant"]["grant_id"]

        seen.clear()
        with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, {"structuredContent": {"Emails": [old_msg]}}]):
            self.assertEqual(post("exception_search", grant_id=gid, query="Receipt")[0], 200)
        self.assertEqual(seen, [True])

        seen.clear()
        with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, {"structuredContent": old_msg}]):
            code, read = post("exception_read", grant_id=gid, message_id="o1")
            self.assertEqual(code, 200)
        self.assertEqual(seen, [True])
        att_id = read["attachments"][0]["attachment_id"]

        seen.clear()
        with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, {"structuredContent": old_msg}]):
            self.assertEqual(post("exception_attachment_preview", grant_id=gid, message_id="o1", attachment_id=att_id)[0], 200)
        self.assertEqual(seen, [True])

        seen.clear()
        self.assertEqual(post("revoke_exception", grant_id=gid)[0], 200)
        self.assertEqual(seen, [False])

        # prepare_attachment and attachment_status pass allow_retries=False and never retry on provider errors.
        with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, {"structuredContent": recent_msg}]):
            recent_att_id = post("read", message_id="r1")[1]["attachments"][0]["attachment_id"]

        with patch("guard.gmail.time.sleep") as sleep:
            seen.clear()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, limited]) as send:
                self.assertEqual(post("prepare_attachment", message_id="r1", attachment_id=recent_att_id),
                                 (429, {"error": "Mail provider rate limited. Wait before retrying."}))
                self.assertEqual([c.args[0] for c in send.call_args_list],
                                 ["initialize", "notifications/initialized", "tools/call"])
            self.assertEqual(seen, [False])

            seen.clear()
            with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, TimeoutError("private")]) as send, \
                    self.assertLogs(level="ERROR"):
                self.assertEqual(post("prepare_attachment", message_id="r1", attachment_id=recent_att_id),
                                 (502, {"error": "Mail service unavailable."}))
                self.assertEqual([c.args[0] for c in send.call_args_list],
                                 ["initialize", "notifications/initialized", "tools/call"])
            self.assertEqual(seen, [False])

            # Approved attachment_status also keeps allow_retries=False when fetching original from Gmail.
            for fault, expected_code in ((limited, 429), (TimeoutError("private"), 502)):
                with self.subTest(op="attachment_status", expected_code=expected_code):
                    with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, {"structuredContent": recent_msg}]):
                        code, req = post("prepare_attachment", message_id="r1", attachment_id=recent_att_id)
                        self.assertEqual((code, req["status"]), (200, "pending"))
                    att_key = self.decide(req)
                    seen.clear()
                    with patch("guard.gmail.GatewayClient._post", side_effect=[{}, None, fault]) as send, \
                            patch("guard.http.logging.error"):
                        code, res = post("attachment_status", **att_key)
                    self.assertEqual(code, expected_code)
                    self.assertNotIn("content_base64", str(res))
                    self.assertEqual(seen, [False])
                    self.assertEqual([c.args[0] for c in send.call_args_list],
                                     ["initialize", "notifications/initialized", "tools/call"])
            sleep.assert_not_called()

    def test_policy_drift_storage_failure_and_revoke_all(self):
        self.kit.enroll()
        with patch("time.time", return_value=int(time.time())) as clock:
            # Drift before claim rejects claim.
            key = self.decide(self.prepare())
            with patch.dict(self.env, MAIL_MAX_AGE_DAYS="30"):
                self.assertEqual(post("exception_status", **key)[0], 404)
            self.assertFalse(self.provider.calls)

            # Storage failure during claim returns 502 without provider access.
            clock.return_value += 300
            key = self.decide(self.prepare())
            with patch("guard.quota.SQLiteStore.update", side_effect=OSError("private")), self.assertLogs(level="ERROR") as logs:
                self.assertEqual(post("exception_status", **key)[0], 502)
            self.assertNotIn("private", str(logs.output))
            self.assertFalse(self.provider.calls)

            # Drift after lease creation invalidates active lease immediately.
            clock.return_value += 901
            g1 = self.open_lease(reason="First session")
            g2 = self.open_lease(reason="Second session")
            self.assertEqual(len(post("policy")[1]["exceptions"]["active_grants"]), 2)
            with patch.dict(self.env, MAIL_EXCEPTION_MAX_READS="5"):
                self.assertEqual(post("policy")[1]["exceptions"]["active_grants"], [])
                self.assertEqual(post("exception_search", grant_id=g1["grant_id"])[0], 404)
                self.assertEqual(post("exception_read", grant_id=g1["grant_id"], message_id="old")[0], 404)

            # Invalid revoke arguments return 400.
            for bad in ({}, dict(all="yes"), dict(grant_id="short"), dict(grant_id=g1["grant_id"], all=True)):
                self.assertEqual(post("revoke_exception", **bad)[0], 400)

            # revoke_exception(all=True) removes all active grants even when daily quota is exhausted.
            self.env.update(MAIL_DAILY_OPERATIONS="1", MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
            self.assertEqual(post("search")[0], 200)
            self.assertEqual(post("search")[0], 429)
            self.assertEqual(post("revoke_exception", all=True), (200, dict(status="revoked", revoked=2)))
            self.assertEqual(post("policy")[1]["exceptions"]["active_grants"], [])

    def test_charged_before_release_and_quota_failure_never_exposes_lease(self):
        self.env.update(MAIL_DAILY_MESSAGES="1", MAIL_DAILY_BYTES="5000", MAIL_DAILY_OPERATIONS="20",
                        MAIL_QUOTA_DB=str(Path(self.tmp) / "quota.sqlite"))
        grant = self.open_lease(max_searches=3, max_reads=2)
        gid = grant["grant_id"]
        # First search returns 1 message (uses the 1 daily message).
        self.assertEqual(post("exception_search", grant_id=gid)[0], 200)
        # Second search returns 1 message -> exceeds MAIL_DAILY_MESSAGES -> 429.
        self.assertEqual(post("exception_search", grant_id=gid)[0], 429)
        # Read also exceeds MAIL_DAILY_MESSAGES -> 429.
        self.assertEqual(post("exception_read", grant_id=gid, message_id="old")[0], 429)

        # Tight byte cap on exception_status returns 429 AND does not commit a retrievable lease.
        key = self.decide(self.prepare(reason="Tight byte cap"))
        self.env.update(MAIL_DAILY_BYTES="100", MAIL_QUOTA_DB=str(Path(self.tmp) / "quota2.sqlite"))
        with self.assertLogs("guard.approval") as logs:
            self.assertEqual(post("exception_status", **key)[0], 429)
        event = json.loads(logs.records[0].getMessage())
        self.assertEqual((event["stage"], event["outcome"], event["kit_http_status"]), ("quota", "limited", 200))
        self.assertEqual(post("exception_status", **key)[1], {"status": "consumed"})
        self.assertEqual([g["grant_id"] for g in post("policy")[1]["exceptions"]["active_grants"]], [gid])
