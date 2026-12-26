"""Task GETs against an HTTP/1.1 peer on loopback and synthetic wire responses."""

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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from werkzeug.serving import make_ssl_devcert

from guard import poll
from guard.quota import configured_quota
from test_exceptions import Kit, http_reply, post, settings

REJECTION = b'{"error":"request_rejected"}'
JSON = b"Content-Type: application/json\r\n"


class Peer(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append((self.path, self.client_address, self.headers["Authorization"]))
        action = next(self.server.actions, "ok")
        if action in ("stall", "partial"):
            self.close_connection = True
            if action == "partial":
                time.sleep(0.25)
                self.wfile.write(b"HTTP/1.1 ")
            self.server.stop.wait(6)
            return
        self.send_response_only(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(REJECTION)))
        self.end_headers()
        if action == "trickle":
            self.close_connection = True
            for byte in REJECTION:
                if self.server.stop.wait(0.2):
                    break
                try:
                    self.wfile.write(bytes([byte]))
                except ConnectionError:
                    break
            return
        self.wfile.write(REJECTION)
        if action == "stale":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_WR)
            self.server.closed.set()


class Polling(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(self.tmp), clear=True))
        self.env.update(MAIL_APPROVAL_TEST="true")
        self.token = Path(self.env["MAIL_APPROVAL_API_TOKEN_FILE"])
        provider = self.enterContext(patch("guard.http.configured", side_effect=AssertionError("No mail")))
        self.addCleanup(provider.assert_not_called)

    def serve(self, *actions, context=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Peer)
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        server.seen, server.actions = [], iter(actions)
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

    def check(self, expected=200):
        with self.assertLogs("guard.approval") as logs:
            code, result = post("approval_test_status", diagnostic=True)
        self.assertEqual(code, expected)
        if code == 200:
            self.assertEqual(result, {"status": "reachable"})
        else:
            self.assertEqual(set(result), {"error"})
        record, = logs.records
        event = json.loads(record.getMessage())
        self.assertIs(event["diagnostic"], True)
        self.assertNotIn(self.token.read_text("ascii"), record.getMessage())
        return event

    def test_reuse_is_exclusive_to_one_origin_and_bearer(self):
        first = self.serve()
        old = self.token.read_text("ascii")
        self.assertFalse(self.check()["reused"])
        self.assertTrue(self.check()["reused"])
        new = secrets.token_urlsafe()
        self.token.write_text(new, encoding="ascii")
        self.assertFalse(self.check()["reused"])
        self.assertEqual(first.seen[0][1], first.seen[1][1])
        self.assertNotEqual(first.seen[1][1], first.seen[2][1])
        self.assertEqual([r[2] for r in first.seen], ["Bearer " + value for value in (old, old, new)])
        second = self.serve()
        self.assertFalse(self.check()["reused"])
        self.assertEqual((len(first.seen), len(second.seen)), (3, 1))

    def test_stale_keepalive_and_timeout_recover_on_one_fresh_connection_without_double_charge(self):
        server = self.serve("stale", "ok", "stall", "ok")
        self.env.update(MAIL_QUOTA_DB=str(Path(self.tmp) / "quota"), MAIL_DAILY_OPERATIONS="3",
                        MAIL_DAILY_BYTES="69")
        self.check()
        self.assertTrue(server.closed.wait(2))
        for failure in ("disconnect", "timeout"):
            event = self.check()
            self.assertEqual((event["attempts"], event["first_outcome"], event["retry_outcome"]), (2, failure, "ok"))
            self.assertTrue(event["reused"] and event["recovered"])
            self.assertIn(event["first_phase"], ("send", "headers"))
            self.assertEqual((event["retry_phase"], event["kit_http_status"]), ("done", 403))
        self.assertEqual(len(server.seen), 4)
        self.assertEqual(server.seen[2][0], server.seen[3][0])
        self.assertNotEqual(server.seen[2][1], server.seen[3][1])
        quota = configured_quota(None)
        self.assertEqual(quota.store.read(quota.key), dict(operations=3, messages=0, bytes=69))

    def test_two_real_timeouts_and_a_trickling_body_are_bounded_and_never_reused(self):
        server = self.serve("stall", "stall", "trickle")
        start = time.monotonic()
        event = self.check(404)
        self.assertLess(time.monotonic() - start, 4.8)
        self.assertGreaterEqual(event["poll_ms"], 3000)
        self.assertEqual((event["attempts"], event["first_phase"], event["retry_phase"]), (2, "headers", "headers"))
        self.assertEqual((event["first_outcome"], event["retry_outcome"]), ("timeout", "timeout"))
        self.assertFalse(event["recovered"])
        self.assertEqual(server.seen[0][0], server.seen[1][0])
        start = time.monotonic()
        event = self.check(404)
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertEqual((event["attempts"], event["first_phase"], event["first_outcome"]), (1, "body", "timeout"))
        self.assertFalse(self.check()["reused"])
        self.assertEqual(len({r[1] for r in server.seen}), 4)

    def test_worker_after_tls_timeout_can_reuse_the_recovery_connection(self):
        cert, key = make_ssl_devcert(str(Path(self.tmp) / "peer"), host="owner.example.org")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = self.serve("partial", "ok", "ok", context=context)
        self.env.update(SSL_CERT_FILE=cert, MAIL_APPROVAL_BASE_URL="https://owner.example.org")
        connect = socket.create_connection

        def loopback(address, *args, **kwargs):
            self.assertEqual(address, ("owner.example.org", 443))
            return connect(server.server_address, *args, **kwargs)

        with ThreadPoolExecutor(1) as first, ThreadPoolExecutor(1) as second:
            # Give the worker interrupted in SSL_read a healthy socket opened by its peer.
            workers = iter((first, second, first, second))
            with patch("socket.create_connection", loopback), \
                    patch.object(poll._workers, "submit", side_effect=lambda *a: next(workers).submit(*a)):
                recovered = self.check()
                self.assertEqual((recovered["first_outcome"], recovered["recovered"]), ("timeout", True))
                following = self.check()
                self.assertEqual((following["attempts"], following["reused"]), (1, True))
        self.assertEqual(len(server.seen), 3)
        self.assertNotEqual(server.seen[0][1], server.seen[1][1])
        self.assertEqual(server.seen[1][1], server.seen[2][1])

    def test_only_the_exact_authenticated_rejection_counts(self):
        kit = Kit(self, self.tmp)
        chunked = b"%x\r\n" % len(REJECTION) + REJECTION + b"\r\n0\r\n\r\n"
        kit.fetch.side_effect = [http_reply(403, chunked, JSON + b"Transfer-Encoding: chunked\r\n")]
        self.assertEqual(self.check()["kit_http_status"], 403)
        for code in (200, 301, 302, 307, 308, 401, 404, 409, 429, 500, 503):
            with self.subTest(code=code):
                kit.fetch.side_effect = [http_reply(code, REJECTION, JSON + b"Location: https://other.example.org\r\n")]
                event = self.check(code if code in (409, 429) else 404)
                self.assertEqual((event["attempts"], event["kit_http_status"], event["first_outcome"]),
                                 (1, code, "http_error"))
        for body, headers in (
            (REJECTION, b"Content-Type: text/html\r\n"), (REJECTION, JSON * 2), (b"Forbidden", JSON),
            (b'{"error":"other"}', JSON), (b'{"error":"request_rejected","extra":1}', JSON),
            (b'{"error":"other","error":"request_rejected"}', JSON), (b'{"error":NaN}', JSON),
            (b"[" + REJECTION + b"]", JSON), (REJECTION + b"\xff", JSON), (REJECTION.ljust(65537), JSON),
            (REJECTION, JSON + b"Content-Encoding: gzip\r\n"), (REJECTION, JSON + b"Content-Length: 80\r\n"),
            (REJECTION, JSON + b"Content-Length: 28\r\n" * 2),
            (REJECTION, JSON + b"Transfer-Encoding: chunked\r\nContent-Length: 28\r\n"),
        ):
            with self.subTest(size=len(body), headers=headers):
                kit.fetch.side_effect = [http_reply(403, body, headers)]
                event = self.check(404)
                self.assertEqual((event["attempts"], event["first_outcome"]), (1, "rejected"))
        self.env.update(MAIL_DAILY_BYTES="22", MAIL_QUOTA_DB=str(Path(self.tmp) / "quota"))
        kit.fetch.side_effect = [TimeoutError(), http_reply(403, REJECTION)]
        event = self.check(429)
        self.assertEqual((event["stage"], event["retry_outcome"], event["recovered"]), ("quota", "ok", False))

    def test_late_connection_never_sends_or_returns_to_pool(self):
        slow = Mock()
        gate, closed = threading.Event(), threading.Event()
        slow.connect.side_effect = lambda: gate.wait(3)
        slow.close.side_effect = closed.set
        with patch("guard.poll._connection", return_value=slow), patch("guard.poll.BUDGET", 0.15):
            try:
                event = self.check(404)
                self.assertEqual((event["first_phase"], event["attempts"]), ("connect", 1))
            finally:
                gate.set()
        self.assertTrue(closed.wait(2))
        slow.request.assert_not_called()
        self.serve()
        self.assertFalse(self.check()["reused"])

    def test_bad_service_url_fails_before_connecting(self):
        with patch("guard.poll._connection") as connect:
            for base in ("http://owner.example.org", "https://owner.example.org/", "https://user@owner.example.org",
                         "https://owner.example.org?query", "https://owner.example.org:444"):
                self.env["MAIL_APPROVAL_BASE_URL"] = base
                self.assertEqual(self.check(503)["attempts"], 0)
            connect.assert_not_called()
