import io
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from guard.http import dispatch
from guard.model import Attachment, Message
from guard.quota import BlobStore, Exceeded, Quota, SQLiteStore
from guard.service import Guard, Policy
from tests.test_policy import Fake


class Blob:
    def __init__(self):
        self.data = {}
        self.lock = threading.Lock()

    def __call__(self, req, timeout):
        self.assert_request(req)
        with self.lock:
            version, data = self.data.get(req.full_url, (0, b""))
            if req.get_method() == "GET":
                if not version:
                    raise HTTPError(req.full_url, 404, "", {"x-ms-error-code": "BlobNotFound"}, None)
                response = io.BytesIO(data)
                response.headers = {"ETag": str(version)}
                return response
            expected = req.get_header("If-match") if version else req.get_header("If-none-match")
            if expected != (str(version) if version else "*"):
                raise HTTPError(req.full_url, 412, "", {}, None)
            self.data[req.full_url] = (version + 1, req.data)
            response = io.BytesIO()
            response.status = 201
            return response

    @staticmethod
    def assert_request(req):
        assert req.get_header("Authorization") == "Bearer synthetic"
        assert req.get_header("X-ms-date") and req.get_header("X-ms-version")
        assert req.get_method() in ("GET", "PUT")
        assert "caller" not in req.full_url and "mailbox" not in req.full_url


class Quotas(unittest.TestCase):
    def exercise(self, store):
        def reserve(_):
            try:
                Quota(store(), "mailbox", "caller", {"messages": 7}).charge(messages=1)
                return 1
            except Exceeded:
                return 0

        with ThreadPoolExecutor(6) as pool:
            self.assertEqual(sum(pool.map(reserve, range(24))), 7)
        self.assertEqual(reserve(None), 0)
        for mailbox, caller in [("mailbox", "other"), ("other", "caller")]:
            Quota(store(), mailbox, caller, {"messages": 1}).charge(messages=1)
        with self.assertRaises(Exceeded):
            Quota(store(), "mailbox", "CALLER", {"messages": 7}).charge(messages=1)

    def test_sqlite_reopen_and_parallel_writers(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "state.sqlite"
            self.exercise(lambda: SQLiteStore(path))
            with sqlite3.connect(path) as db:
                rows = db.execute("SELECT key, counters FROM quotas").fetchall()
            db.close()
            self.assertEqual(len(rows), 3)
            self.assertNotIn("mailbox", str(rows))
            self.assertNotIn("caller", str(rows))

    def test_blob_replicas_and_conflicting_updates(self):
        remote = Blob()
        with patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=remote):
            self.exercise(lambda: BlobStore("https://example.blob.core.windows.net/counters"))
            self.assertEqual(len(remote.data), 3)
            for _, raw in remote.data.values():
                self.assertEqual(set(json.loads(raw)), {"bytes", "messages", "operations"})

    def test_exact_response_bytes_and_daily_operations(self):
        with tempfile.TemporaryDirectory() as folder, patch("guard.http.configured", return_value=Guard(Fake(
                Message("a", text="Žlutý sešit"), Message("b")))) as configured:
            with patch.dict("os.environ", {}, clear=True) as env:
                status, result = dispatch("search", b"{}")
                self.assertEqual(status, 200)
                size = len(json.dumps(result).encode())
                env.update(MAIL_MAILBOX_ID="example", MAIL_QUOTA_DB=str(Path(folder) / "state.sqlite"),
                           MAIL_DAILY_OPERATIONS="2", MAIL_DAILY_BYTES=str(size), MAIL_DAILY_MESSAGES="3")
                self.assertEqual(dispatch("search", b"{}")[0], 200)
                self.assertEqual(dispatch("read", b'{"message_id":"a"}')[0], 429)
                configured.reset_mock()
                self.assertEqual(dispatch("search", b"{}")[0], 429)
                configured.assert_not_called()
                self.assertEqual(dispatch("search", b'{"caller":"other"}')[0], 400)
                with self.assertLogs(level="ERROR"):
                    self.assertEqual(dispatch("search", b"{}", caller="azure")[0], 503)
                configured.assert_not_called()

    def test_changed_version_is_reloaded_not_overwritten(self):
        store = BlobStore("https://example.blob.core.windows.net/test")
        quota = Quota(store, "mailbox", "caller", {"operations": 1})
        latest = io.BytesIO(b'{"operations":1,"bytes":0,"messages":0}')
        latest.headers = {"ETag": "new"}
        with patch.object(store, "_request", side_effect=[
            HTTPError("", 404, "", {"x-ms-error-code": "BlobNotFound"}, None),
            HTTPError("", 412, "", {}, None), latest,
        ]):
            self.assertRaises(Exceeded, quota.charge, operations=1)

    def test_batch_charges_each_id_before_mail_then_exact_bytes_before_release(self):
        provider = Fake(Message("a", text="Order", attachments=[Attachment("bill.pdf", "application/pdf", b"synthetic")]))
        guard = Guard(provider, Policy(attachments=True))
        ids = [guard.read("a")["attachments"][0]["attachment_id"], "1"*64]
        raw = json.dumps(dict(message_id="a", attachment_ids=ids)).encode()
        self.enterContext(patch("guard.documents.convert", return_value=dict(status="ok", blocks=[["page", "Žlutý sešit"]])))
        result = guard.attachment_previews("a", ids)
        self.assertEqual([r["status"] for r in result["results"]], ["ok", "not_found"])
        size = len(json.dumps(result).encode())
        with tempfile.TemporaryDirectory() as folder, patch("guard.http.configured", return_value=guard), \
                patch.dict("os.environ", {"MAIL_QUOTA_DB": str(Path(folder)/"state.sqlite")}, clear=True) as env:
            for field in ("OPERATIONS", "MESSAGES", "BYTES"):
                with self.subTest(field=field), patch.dict(env, MAIL_MAILBOX_ID=field,
                        **{"MAIL_DAILY_" + field: str(size-1 if field == "BYTES" else 1)}):
                    provider.calls.clear()
                    status, response = dispatch("attachment_previews", raw)
                    self.assertEqual(status, 429)
                    self.assertNotIn("results", response)
                    self.assertEqual(len(provider.calls), int(field == "BYTES"))
            env.update(MAIL_MAILBOX_ID="exact", MAIL_DAILY_OPERATIONS="2", MAIL_DAILY_MESSAGES="2",
                       MAIL_DAILY_BYTES=str(size))
            self.assertEqual(dispatch("attachment_previews", raw, caller=None)[0], 200)
            self.assertEqual(dispatch("read", b'{"message_id":"a"}')[0], 429)
            key = Quota(None, "exact", "local", {}).key
            db = sqlite3.connect(env["MAIL_QUOTA_DB"])
            try:
                counters, = db.execute("SELECT counters FROM quotas WHERE key=?", (key,)).fetchone()
            finally:
                db.close()
            self.assertEqual(json.loads(counters), dict(operations=2, messages=2, bytes=size))

    def test_missing_container_or_corrupt_state_never_resets(self):
        store = BlobStore("https://example.blob.core.windows.net/test")
        quota = Quota(store, "box", "principal", {"operations": 2})
        with patch.object(store, "_request", side_effect=HTTPError("", 404, "", {}, None)):
            self.assertRaises(HTTPError, quota.charge, operations=1)
        invalid = io.BytesIO(b'{"operations":-1,"messages":0,"bytes":0}')
        invalid.headers = {"ETag": "new"}
        with patch.object(store, "_request", return_value=invalid):
            self.assertRaises(ValueError, quota.charge, operations=1)
