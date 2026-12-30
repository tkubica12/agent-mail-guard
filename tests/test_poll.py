"""Kit status exchanges against an HTTP/1.1 peer on loopback and synthetic wire responses."""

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
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from werkzeug.serving import make_ssl_devcert

from approval_kit import Busy, SlowDown, Unavailable
from approval_kit.client import EVALUATE, REQUESTS
from guard import poll
from guard.approval import Collection, NotConfigured, PollUnavailable, ReevaluationUnavailable, client
from tests.test_exceptions import http_reply, settings

TASK = b'{"task":{"status":"pending"}}'
JSON = b"Content-Type: application/json\r\n"


class Peer(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.reply(TASK)

    def do_POST(self):
        self.server.posts.append((self.headers["Content-Type"], self.headers.get("Idempotency-Key"),
                                  json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.reply(b'{"decision":false}')

    def reply(self, body):
        self.server.seen.append((self.path, self.client_address, self.headers["Authorization"]))
        action = next(self.server.actions, "ok")
        if action == "late" and self.server.stop.wait(10.5):
            self.close_connection = True
            return
        if action in ("stall", "partial"):
            self.close_connection = True
            if action == "partial":
                time.sleep(0.25)
                self.wfile.write(b"HTTP/1.1 ")
            self.server.stop.wait(6)
            return
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if action == "trickle":
            self.close_connection = True
            for byte in body:
                if self.server.stop.wait(0.2):
                    break
                try:
                    self.wfile.write(bytes([byte]))
                except ConnectionError:
                    break
            return
        self.wfile.write(body)
        if action == "stale":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_WR)
            self.server.closed.set()


class Polling(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(self.tmp), clear=True))
        self.path = REQUESTS + "/" + secrets.token_urlsafe(24)
        self.token = Path(self.env["MAIL_APPROVAL_API_TOKEN_FILE"])

    def serve(self, *actions, context=None):
        class Server(ThreadingHTTPServer):
            def get_request(self):
                conn, addr = super().get_request()
                if not context:
                    return conn, addr
                try:
                    return context.wrap_socket(conn, server_side=True), addr
                except BaseException:
                    conn.close()
                    raise

        server = Server(("127.0.0.1", 0), Peer)
        server.seen, server.posts, server.actions = [], [], iter(actions)
        server.closed, server.stop = threading.Event(), threading.Event()
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.stop.set)
        self.addCleanup(poll.close_idle)
        self.env["MAIL_APPROVAL_BASE_URL"] = f"http://127.0.0.1:{server.server_port}"
        return server

    def get(self, error=None):
        collection = Collection()
        collection.deadline = time.time() + 300
        with self.assertRaises(error) if error else nullcontext():
            api = client(azure=False, collection=collection)
            self.assertEqual(api._call(self.path), json.loads(TASK))
            poll.release(collection)
        return collection

    def check_reuse(self, expected):
        (_, _, _, reused), = self.get().attempts
        self.assertIs(reused, expected)

    def reserved(self):
        collection = Collection()
        api = client(azure=False, collection=collection)
        now = int(time.time())
        item = dict(id=self.path.split("/")[-1], expires=now + 300, next_poll=now + 5)
        api.trust.store.update(api.key, lambda _: item, {})
        return collection, api

    def test_reuse_is_exclusive_to_one_origin_and_bearer(self):
        first = self.serve()
        old = self.token.read_text("ascii")
        self.check_reuse(False)
        self.check_reuse(True)
        new = secrets.token_urlsafe()
        self.token.write_text(new, encoding="ascii")
        self.check_reuse(False)
        self.assertEqual(first.seen[0][1], first.seen[1][1])
        self.assertNotEqual(first.seen[1][1], first.seen[2][1])
        self.assertEqual([r[2] for r in first.seen], ["Bearer " + value for value in (old, old, new)])
        second = self.serve()
        self.check_reuse(False)
        self.assertEqual((len(first.seen), len(second.seen)), (3, 1))

    def test_stale_keepalive_and_timeout_recover_on_one_fresh_connection(self):
        server = self.serve("stale", "ok", "stall", "ok")
        self.get()
        self.assertTrue(server.closed.wait(2))
        for failure in ("disconnect", "timeout"):
            first, retry = self.get().attempts
            self.assertIn(first[0], ("send", "headers"))
            self.assertEqual((first[1], first[3]), (failure, True))
            self.assertEqual((retry[0], retry[1], retry[3]), ("done", "ok", False))
        self.assertEqual(len(server.seen), 4)
        self.assertTrue(all(path == self.path for path, _, _ in server.seen))
        self.assertNotEqual(server.seen[2][1], server.seen[3][1])

    def test_read_retries_up_to_three_full_attempts_and_recovers_on_third(self):
        self.assertEqual((poll.BUDGET, poll.ATTEMPT, poll.REUSED_ATTEMPT, poll.MAX_ATTEMPTS), (38, 12, 2, 3))
        self.assertGreaterEqual(poll.BUDGET, poll.MAX_ATTEMPTS * poll.ATTEMPT)
        with patch.multiple(poll, ATTEMPT=0.6, BUDGET=2.0):
            server = self.serve("stall", "stall", "ok", "ok")
            attempts = self.get().attempts
            self.assertEqual([attempt[:2] for attempt in attempts],
                             [("headers", "timeout"), ("headers", "timeout"), ("done", "ok")])
            self.assertEqual([attempt[3] for attempt in attempts], [False, False, False])
            self.assertGreaterEqual(attempts[0][2], 500)
            self.assertGreaterEqual(attempts[1][2], 500)
            self.assertEqual(len({r[1] for r in server.seen}), 3)
            self.check_reuse(True)
            self.assertEqual(server.seen[2][1], server.seen[3][1])
            poll.close_idle()

            server = self.serve("stall", "stall", "stall")
            attempts = self.get(PollUnavailable).attempts
            self.assertEqual([attempt[:2] for attempt in attempts], [("headers", "timeout")] * 3)
            self.assertEqual([attempt[3] for attempt in attempts], [False, False, False])
            self.assertTrue(all(attempt[2] >= 500 for attempt in attempts))
            self.assertEqual(len({r[1] for r in server.seen}), 3)

        with patch.multiple(poll, REUSED_ATTEMPT=0.25, ATTEMPT=0.6, BUDGET=2.0):
            server = self.serve("ok", "stall", "stall", "ok")
            self.get()
            attempts = self.get().attempts
            self.assertEqual([attempt[:2] for attempt in attempts],
                             [("headers", "timeout"), ("headers", "timeout"), ("done", "ok")])
            self.assertEqual([attempt[3] for attempt in attempts], [True, False, False])
            self.assertLess(attempts[0][2], 500)
            self.assertGreaterEqual(attempts[1][2], 500)
            self.assertEqual(len(server.seen), 4)

    def test_reevaluate_timeout_never_retries(self):
        with patch.multiple(poll, ATTEMPT=0.5, BUDGET=2.0):
            for reused in (True, False):
                with self.subTest(reused=reused):
                    server = self.serve("ok", "stall")
                    collection, api = self.reserved()
                    api._call(self.path)
                    if not reused:
                        poll.release(collection)
                        poll.close_idle()
                    self.assertRaises(ReevaluationUnavailable, api._call, EVALUATE, {"check": True})
                    self.assertEqual(len(server.posts), 1)
                    self.assertEqual((collection.reevaluate_phase, collection.reevaluate_reused), ("headers", reused))
                    self.assertEqual(collection.failure, "timeout")

    def test_two_real_timeouts_and_a_trickling_body_are_bounded_and_never_reused(self):
        self.enterContext(patch.multiple(poll, ATTEMPT=1, BUDGET=1.5))
        server = self.serve("stall", "stall", "trickle")
        start = time.monotonic()
        attempts = self.get(PollUnavailable).attempts
        self.assertTrue(1.3 <= time.monotonic() - start < 2.8)
        self.assertEqual([attempt[:2] for attempt in attempts], [("headers", "timeout")] * 2)
        self.assertEqual(server.seen[0][0], server.seen[1][0])
        start = time.monotonic()
        attempt, = self.get(PollUnavailable).attempts
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertEqual(attempt[:2], ("body", "timeout"))
        self.check_reuse(False)
        self.assertEqual(len({r[1] for r in server.seen}), 4)

    def tls(self, *actions):
        cert, key = make_ssl_devcert(str(Path(self.tmp) / "peer"), host="owner.example.org")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = self.serve(*actions, context=context)
        self.env.update(SSL_CERT_FILE=cert, MAIL_APPROVAL_BASE_URL="https://owner.example.org")
        connect = socket.create_connection

        def loopback(address, *args, **kwargs):
            self.assertEqual(address, ("owner.example.org", 443))
            return connect(server.server_address, *args, **kwargs)

        self.enterContext(patch("socket.create_connection", loopback))
        return server

    def test_worker_after_tls_timeout_can_reuse_the_recovery_connection(self):
        self.enterContext(patch.object(poll, "ATTEMPT", 1.5))
        server = self.tls("partial", "ok", "ok")
        with ThreadPoolExecutor(1) as first, ThreadPoolExecutor(1) as second:
            # Give the worker interrupted in SSL_read a healthy socket opened by its peer.
            workers = iter((first, second, first, second))
            with patch.object(poll._workers, "submit", side_effect=lambda *a: next(workers).submit(*a)):
                first_try, recovery = self.get().attempts
                self.assertEqual((first_try[1], recovery[1]), ("timeout", "ok"))
                self.check_reuse(True)
        self.assertEqual(len(server.seen), 3)
        self.assertNotEqual(server.seen[0][1], server.seen[1][1])
        self.assertEqual(server.seen[1][1], server.seen[2][1])

    def test_fresh_tls_get_waits_for_a_late_first_byte_without_restarting(self):
        server = self.tls("late")
        attempt, = self.get().attempts
        self.assertEqual(attempt[:2], ("done", "ok"))
        self.assertGreaterEqual(attempt[2], 10000)
        self.assertEqual(len(server.seen), 1)

    def test_only_the_same_claim_and_credential_can_reuse_the_get_for_a_post(self):
        server = self.tls()
        body = {"context": {"approval": {"id": secrets.token_urlsafe(24)}}}
        for rotate in (False, True):
            with self.subTest(rotate=rotate):
                collection, api = self.reserved()
                api._call(self.path)
                self.check_reuse(False)  # An overlapping poll cannot borrow this socket.
                if rotate:
                    api.token = secrets.token_urlsafe()
                self.assertEqual(api._call(EVALUATE, body), {"decision": False})
                task, other, evaluation = server.seen[-3:]
                self.assertNotEqual(other[1], task[1])
                self.assertNotEqual(other[1], evaluation[1])
                self.assertEqual(task[1] == evaluation[1], not rotate)
                self.assertEqual((evaluation[0], evaluation[2]), (EVALUATE, "Bearer " + api.token))
                self.assertEqual((collection.reevaluate_phase, collection.reevaluate_reused), ("done", not rotate))
        self.assertEqual(server.posts, [("application/json", None, body)] * 2)

    def test_a_stale_socket_before_post_never_triggers_a_second_send(self):
        for serve in (self.serve, self.tls):
            with self.subTest(transport=serve.__name__):
                server = serve("stale")
                collection, api = self.reserved()
                api._call(self.path)
                self.assertTrue(server.closed.wait(2))
                self.assertRaises(ReevaluationUnavailable, api._call, EVALUATE, {})
                self.assertTrue(collection.reevaluate_reused)
                self.assertEqual(collection.failure, "transport")
                self.assertEqual(len(server.seen), 1)

    def test_http_errors_redirects_and_invalid_json_responses_never_retry(self):
        conn = self.enterContext(patch("guard.poll._connection")).return_value
        self.addCleanup(poll.close_idle)
        chunked = b"%x\r\n" % len(TASK) + TASK + b"\r\n0\r\n\r\n"
        conn.getresponse.return_value = http_reply(200, chunked, JSON + b"Transfer-Encoding: chunked\r\n")
        self.assertEqual(self.get().kit_http_status, 200)
        redirect = JSON + b"Location: https://other.example.org\r\n"
        for code in (301, 302, 303, 307, 308, 401, 403, 404, 409, 429, 500, 503):
            with self.subTest(code=code):
                conn.getresponse.return_value = http_reply(code, TASK, redirect)
                result = self.get({409: Busy, 429: SlowDown}.get(code, Unavailable))
                attempt, = result.attempts
                self.assertEqual((result.kit_http_status, attempt[1]), (code, "http_error"))
        length = b"Content-Length: %d\r\n" % len(TASK)
        for body, headers in (
            (TASK, b"Content-Type: text/html\r\n"), (TASK, JSON * 2), (b"Forbidden", JSON),
            (b'{"task":{"status":"denied","status":"pending"}}', JSON), (b'{"value":NaN}', JSON),
            (b"[" + TASK + b"]", JSON), (TASK + b"\xff", JSON), (TASK.ljust(65537), JSON),
            (TASK, JSON + b"Content-Encoding: gzip\r\n"),
            (TASK, JSON + length * 2), (TASK, JSON + b"Transfer-Encoding: chunked\r\n" + length),
        ):
            with self.subTest(size=len(body), headers=headers):
                conn.getresponse.return_value = http_reply(200, body, headers)
                attempt, = self.get(Unavailable).attempts
                self.assertEqual(attempt[1], "rejected")
        conn.getresponse.return_value = http_reply(200, TASK, JSON + b"Content-Length: 80\r\n")
        attempt, = self.get(PollUnavailable).attempts
        self.assertEqual(attempt[:2], ("body", "disconnect"))

    def test_late_connection_never_sends_or_returns_to_pool(self):
        slow = Mock()
        gate, closed = threading.Event(), threading.Event()
        slow.connect.side_effect = lambda: gate.wait(3)
        slow.close.side_effect = closed.set
        with patch("guard.poll._connection", return_value=slow), patch("guard.poll.BUDGET", 0.15), \
                patch("guard.poll.time", wraps=time) as clock:
            # A future may time out before the next monotonic clock tick.
            clock.monotonic.return_value = time.monotonic()
            try:
                attempt, = self.get(Unavailable).attempts
                self.assertEqual(attempt[:2], ("connect", "timeout"))
            finally:
                gate.set()
            self.assertTrue(closed.wait(2))
        slow.request.assert_not_called()
        self.serve()
        self.check_reuse(False)

    def test_missing_reservation_or_bad_service_url_fails_before_connecting(self):
        with patch("guard.poll._connection") as connect:
            api = client(azure=False, collection=Collection())
            self.assertRaises(Unavailable, api._call, self.path)
            for base in ("http://owner.example.org", "https://owner.example.org/", "https://user@owner.example.org",
                         "https://owner.example.org?query", "https://owner.example.org:444"):
                self.env["MAIL_APPROVAL_BASE_URL"] = base
                self.assertFalse(self.get(NotConfigured).attempts)
            connect.assert_not_called()
