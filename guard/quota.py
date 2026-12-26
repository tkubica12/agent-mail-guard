"""Daily UTC counters and atomic JSON stores. Keep approval storage separate."""

import hashlib
import json
import os
import random
import re
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone
from email.utils import formatdate
from urllib.error import HTTPError
from urllib.request import Request

from .azure import managed_identity_token, open_request

FIELDS = ("operations", "messages", "bytes")


class Exceeded(Exception):
    pass


def _increment(current, delta, limits):
    if not isinstance(current, dict) or current.keys() != set(FIELDS):
        raise ValueError("Invalid quota state")
    result = {}
    for name in FIELDS:
        if type(current[name]) is not int or current[name] < 0:
            raise ValueError("Invalid counter")
        result[name] = current[name] + delta.get(name, 0)
        if name in limits and result[name] > limits[name]:
            raise Exceeded()
    return result


class SQLiteStore:
    def __init__(self, path):
        if not path or path == ":memory:":
            raise ValueError("Persistent quota path required")
        self.path = path

    def add(self, key, delta, limits):
        self.update(key, lambda current: _increment(current, delta, limits), dict.fromkeys(FIELDS, 0))

    def read(self, key):
        if not os.path.exists(self.path):
            return None
        with closing(sqlite3.connect(self.path, timeout=10)) as db:
            try:
                row = db.execute("SELECT counters FROM quotas WHERE key = ?", (key,)).fetchone()
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc):
                    raise
                return None
        return json.loads(row[0]) if row else None

    def update(self, key, change, initial, *, skip_unchanged=False):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS quotas (key TEXT PRIMARY KEY, counters TEXT NOT NULL)")
            row = db.execute("SELECT counters FROM quotas WHERE key = ?", (key,)).fetchone()
            current = json.loads(row[0]) if row else initial
            updated = change(current)
            encoded = json.dumps(updated)
            if not (skip_unchanged and row and updated is current and encoded == row[0]):
                db.execute("INSERT OR REPLACE INTO quotas VALUES (?, ?)", (key, encoded))
            return updated


class BlobStore:
    def __init__(self, url):
        if not re.fullmatch(r"https://[a-z0-9]{3,24}\.blob\.core\.windows\.net/[a-z0-9-]{3,63}/?", url):
            raise ValueError("Private Blob container URL required")
        self.url = url.rstrip("/")

    def _request(self, key, headers, data=None):
        token = managed_identity_token("https://storage.azure.com/")
        req = Request(f"{self.url}/{key}.json", data=data, method="GET" if data is None else "PUT",
                      headers={"Authorization": "Bearer " + token, "x-ms-version": "2023-11-03",
                               "x-ms-date": formatdate(usegmt=True), **headers})
        return open_request(req, timeout=10)

    def add(self, key, delta, limits):
        self.update(key, lambda current: _increment(current, delta, limits), dict.fromkeys(FIELDS, 0))

    def read(self, key):
        try:
            with self._request(key, {}) as response:
                return json.load(response)
        except HTTPError as exc:
            if exc.code == 404 and exc.headers.get("x-ms-error-code") == "BlobNotFound":
                return None
            raise

    def update(self, key, change, initial, *, skip_unchanged=False):
        # Re-evaluate the transition on each conflict. No external side effects
        # (in particular no mail reads) until this write has been confirmed.
        for attempt in range(8):
            try:
                with self._request(key, {}) as response:
                    etag = response.headers.get("ETag")
                    if not etag:
                        raise RuntimeError("Missing state version")
                    previous = response.read()
                    current = json.loads(previous)
                    condition = {"If-Match": etag}
            except HTTPError as exc:
                if exc.code != 404 or exc.headers.get("x-ms-error-code") != "BlobNotFound":
                    raise
                previous = None
                current = initial
                condition = {"If-None-Match": "*"}
            updated = change(current)
            encoded = json.dumps(updated).encode()
            if skip_unchanged and updated is current and encoded == previous:
                return updated
            headers = {"x-ms-blob-type": "BlockBlob", "Content-Type": "application/json", **condition}
            try:
                with self._request(key, headers, encoded) as response:
                    if response.status != 201:
                        raise RuntimeError("Counter write not confirmed")
                    return updated
            except HTTPError as exc:
                if exc.code != 412 and not (exc.code == 409 and exc.headers.get("x-ms-error-code") == "BlobAlreadyExists"):
                    raise
                time.sleep(random.uniform(0, min(0.5, 0.02 * 2**attempt)))
        raise RuntimeError("Quota contention")


class Quota:
    def __init__(self, store, mailbox: str, caller: str, limits: dict):
        if not mailbox.strip() or not caller.strip() or any(v <= 0 for v in limits.values()):
            raise ValueError("Invalid quota configuration")
        self.store = store
        self.limits = limits
        scope = json.dumps([mailbox, caller.lower()]).encode()
        self.key = datetime.now(timezone.utc).date().isoformat() + "-" + hashlib.sha256(scope).hexdigest()

    def charge(self, **delta):
        self.store.add(self.key, delta, self.limits)


def configured_quota(caller: str | None):
    limits = {}
    for name in FIELDS:
        value = os.getenv("MAIL_DAILY_" + name.upper())
        if value is not None:
            limits[name] = int(value)
    if not limits:
        return None
    if caller is not None:
        store = BlobStore(os.environ["MAIL_QUOTA_BLOB_URL"])
    else:
        store = SQLiteStore(os.environ["MAIL_QUOTA_DB"])
    return Quota(store, os.environ["MAIL_MAILBOX_ID"], caller if caller is not None else "local", limits)
