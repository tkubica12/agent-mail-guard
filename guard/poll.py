"""Bounded HTTP/1.1 for a Kit task GET and its single follow-up evaluation."""

import atexit
import hashlib
import json
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from http.client import HTTPConnection, HTTPSConnection, IncompleteRead, RemoteDisconnected
from threading import Event, Lock
from urllib.error import HTTPError
from urllib.parse import urlsplit

from approval_kit.client import EVALUATE, REQUESTS
from approval_kit.proof import ID, loads, require

BUDGET = 38
ATTEMPT = 12
REUSED_ATTEMPT = 2
MAX_ATTEMPTS = 3
MAX_BODY = 65536
_workers = ThreadPoolExecutor(max_workers=4)
_lock = Lock()
_idle = None


def _swap(value):
    # One active approval per guard. Never share an in-flight socket.
    global _idle
    with _lock:
        previous, _idle = _idle, value
    return previous


def _close(connection):
    if connection is not None:
        with suppress(OSError):
            connection.close()


@atexit.register
def close_idle():
    if idle := _swap(None):
        _close(idle[2])


def release(collection):
    if idle := collection.lease:
        collection.lease = None
        if previous := _swap(idle):
            _close(previous[2])


def _left(end):
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise TimeoutError()
    return remaining


def before(end, call, *args, abandon=None):
    # Socket timeouts alone do not bound name resolution or a trickling peer.
    future = None
    completed = False
    try:
        _left(end)
        future = _workers.submit(call, *args)
        result = future.result(timeout=_left(end))
        _left(end)
        completed = True
        return result
    finally:
        if not completed:
            if future is not None:
                future.cancel()
            if abandon:
                abandon(future)


def _connection(base, end):
    target = urlsplit(base)
    if target.scheme == "https":
        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        return HTTPSConnection(target.hostname, timeout=_left(end), context=context)
    # Client.__init__ permits plain HTTP only for a configured local service.
    require(target.scheme == "http")
    return HTTPConnection(target.hostname, target.port, timeout=_left(end))


def _binding(base, token):
    # Client.__init__ has already checked base with the pinned service_url.
    require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]{32,16384}", token))
    return base, hashlib.sha256(token.encode("ascii")).digest()


class _Exchange:
    def __init__(self, end, expires, key, idle):
        self.end = end
        self.expires = expires
        self.phase = "queue"
        self.abandoned = Event()
        self.connection = self.sock = None
        if idle:
            binding, until, connection = idle
            if binding == key and time.monotonic() < until:
                self.connection = connection
            else:
                _close(connection)
        self.reused = self.connection is not None

    def abandon(self, future):
        self.abandoned.set()
        if future is None:
            _close(self.connection)
            return
        if not future.done() and isinstance(self.sock, socket.socket):
            # Interrupt SSL_read without detaching TLS or blocking its alert write.
            # Shutting down both directions can break the worker's next TLS read.
            with suppress(OSError):
                socket.socket.shutdown(self.sock, socket.SHUT_RD)
        # Never put a late response back in the pool, even after a DNS stall.
        future.add_done_callback(lambda _: _close(self.connection))

    def exchange(self, base, path, token, data=None):
        self.phase = "connect"
        _left(self.end)
        if not self.reused:
            self.connection = _connection(base, self.end)
            self.connection.connect()
        self.sock = self.connection.sock
        self.phase = "send"
        if self.abandoned.is_set() or time.time() >= self.expires:
            raise TimeoutError()
        self.sock.settimeout(_left(self.end))
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
        if data is None:
            self.connection.request("GET", path, headers=headers)
        else:
            headers["Content-Type"] = "application/json"
            self.connection.request("POST", path, body=data, headers=headers)
        self.phase = "headers"
        self.sock.settimeout(_left(self.end))
        with self.connection.getresponse() as response:
            if response.status != 200:
                raise HTTPError("", response.status, "", {}, None)
            self.phase = "body"
            headers = response.headers
            require(not headers.defects and headers.get_content_type() == "application/json"
                    and len(headers.get_all("Content-Type")) == 1)
            lengths = headers.get_all("Content-Length", [])
            transfers = headers.get_all("Transfer-Encoding", [])
            encodings = headers.get_all("Content-Encoding", [])
            require(not transfers or (not lengths and len(transfers) == 1 and response.chunked))
            require(not lengths or (len(lengths) == 1 and lengths[0].isascii() and lengths[0].isdecimal()
                                    and response.length is not None and response.length <= MAX_BODY))
            require(not encodings or (len(encodings) == 1 and encodings[0].lower() == "identity"))
            # For a checked, bounded Content-Length, read() raises IncompleteRead
            # on disconnect. read(n) would silently return the partial body.
            raw = response.read() if lengths else response.read(MAX_BODY + 1)
            require(len(raw) <= MAX_BODY and response.length in (None, 0))
            self.phase = "json"
            return loads(raw.decode("utf-8"))


def read(base, path, token, end, collection):
    require(re.fullmatch(REQUESTS + "/" + ID, path))
    key = _binding(base, token)
    for index in range(MAX_ATTEMPTS):
        start = time.monotonic()
        if start >= end or time.time() >= collection.deadline:
            raise TimeoutError()
        attempt = _Exchange(end, collection.deadline, key, _swap(None) if index == 0 else None)
        # Leave room for fresh connections if an idle socket or early attempt stalls.
        attempt.end = min(end, start + (REUSED_ATTEMPT if attempt.reused else ATTEMPT))
        outcome = "rejected"
        try:
            result = before(attempt.end, attempt.exchange, base, path, token, abandon=attempt.abandon)
        except (TimeoutError, RemoteDisconnected, ConnectionResetError, ConnectionAbortedError, BrokenPipeError,
                ssl.SSLEOFError, ssl.SSLZeroReturnError) as exc:
            timed_out = isinstance(exc, TimeoutError)
            outcome = "timeout" if timed_out else "disconnect"
            # A timeout on the final budget leaves no retry, even if the
            # platform's monotonic clock has not ticked forward yet.
            if (index + 1 >= MAX_ATTEMPTS or attempt.phase not in ("connect", "send", "headers")
                    or (timed_out and attempt.end == end)):
                raise
            # Fresh connection only, and only before any final HTTP response.
        except IncompleteRead:
            outcome = "disconnect"
            raise
        except HTTPError:
            outcome = "http_error"
            raise
        except ssl.SSLError:
            outcome = "tls"
            raise
        except OSError:
            outcome = "transport"
            raise
        else:
            attempt.phase, outcome = "done", "ok"
            if attempt.connection.sock is not None:
                # Keep the socket private until the SDK has checked the task
                # and either requested re-evaluation or finished the claim.
                collection.lease = key, time.monotonic() + 30, attempt.connection
            return result
        finally:
            collection.attempts.append((attempt.phase, outcome, int((time.monotonic() - start) * 1000), attempt.reused))


def reevaluate(base, token, body, end, collection):
    key = _binding(base, token)
    data = json.dumps(body, allow_nan=False).encode()
    # Never borrow another poll's socket or retry a POST, even on disconnect.
    attempt = _Exchange(end, collection.reserved_until, key, collection.lease)
    collection.lease = None
    try:
        result = before(end, attempt.exchange, base, EVALUATE, token, data, abandon=attempt.abandon)
        attempt.phase = "done"
        _close(attempt.connection)
        return result
    finally:
        collection.reevaluate_phase = attempt.phase
        collection.reevaluate_reused = attempt.reused
