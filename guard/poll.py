"""Bounded HTTP/1.1 transport exclusively for Approval Kit task GETs."""

import atexit
import hashlib
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from http.client import HTTPConnection, HTTPSConnection, RemoteDisconnected
from threading import Lock
from urllib.error import HTTPError
from urllib.parse import urlsplit

from approval_kit.client import REQUESTS
from approval_kit.proof import ID, loads, require

BUDGET = 3.5
ATTEMPT = 1.75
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


def _left(end):
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise TimeoutError()
    return remaining


def before(end, call, *args, abandon=None):
    # Socket timeouts alone do not bound name resolution or a trickling peer.
    _left(end)
    future = _workers.submit(call, *args)
    completed = False
    try:
        result = future.result(timeout=_left(end))
        _left(end)
        completed = True
        return result
    finally:
        if not completed:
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


class _Get:
    def __init__(self, end, expires):
        self.end = end
        self.expires = expires
        self.phase = "queue"
        self.reused = False
        self.connection = self.sock = None

    def abandon(self, future):
        if not future.done() and isinstance(self.sock, socket.socket):
            # Interrupt SSL_read without detaching TLS or blocking its alert write.
            # Shutting down both directions can break the worker's next TLS read.
            with suppress(OSError):
                socket.socket.shutdown(self.sock, socket.SHUT_RD)
        # Never put a late response back in the pool, even after a DNS stall.
        future.add_done_callback(lambda _: _close(self.connection))

    def exchange(self, key, path, token, diagnostic, fresh):
        self.phase = "connect"
        _left(self.end)
        if not fresh and (idle := _swap(None)):
            binding, until, connection = idle
            if binding == key and time.monotonic() < until:
                self.connection = connection
                self.reused = True
            else:
                _close(connection)
        if not self.reused:
            self.connection = _connection(key[0], self.end)
            self.connection.connect()
        self.sock = self.connection.sock
        self.phase = "send"
        if self.expires is not None and time.time() >= self.expires:
            raise TimeoutError()
        self.sock.settimeout(_left(self.end))
        self.connection.request("GET", path, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        self.phase = "headers"
        self.sock.settimeout(_left(self.end))
        with self.connection.getresponse() as response:
            if response.status != (403 if diagnostic else 200):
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
            raw = response.read(MAX_BODY + 1)
            require(len(raw) <= MAX_BODY and response.length in (None, 0))
            self.phase = "json"
            reply = loads(raw.decode("utf-8"))
            if diagnostic:
                require(reply == {"error": "request_rejected"})
            return reply


def read(base, path, token, end, collection):
    # Client.__init__ has already checked base with the pinned service_url.
    require(re.fullmatch(REQUESTS + "/" + ID, path))
    require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_.-]{32,16384}", token))
    key = (base, hashlib.sha256(token.encode("ascii")).digest())
    for retry in (False, True):
        start = time.monotonic()
        if start >= end or collection.deadline is not None and time.time() >= collection.deadline:
            raise TimeoutError()
        attempt = _Get(min(end, start + ATTEMPT), collection.deadline)
        outcome = "rejected"
        try:
            result = before(attempt.end, attempt.exchange, key, path, token, collection.diagnostic, retry,
                            abandon=attempt.abandon)
        except (TimeoutError, RemoteDisconnected, ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            outcome = "timeout" if isinstance(exc, TimeoutError) else "disconnect"
            if retry or attempt.phase not in ("connect", "send", "headers"):
                raise
            # A single new connection, only before any final HTTP response.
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
                previous = _swap((key, time.monotonic() + 30, attempt.connection))
                if previous:
                    _close(previous[2])
            return result
        finally:
            collection.attempts.append((attempt.phase, outcome, int((time.monotonic() - start) * 1000), attempt.reused))
