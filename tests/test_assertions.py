"""The guard accepts only the owner's signature over one operation, never a stored status.

The store is written here directly, as anyone with data access to it could.
"""

import base64
import json
import os
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from webauthn.helpers import base64url_to_bytes

from authenticator import OWNER, TestKey
from guard.approval import Approvals, Unavailable, digest, encode
from guard.http import dispatch
from guard.model import Attachment, Message
from guard.service import Guard, Policy
from test_documents import CSV, parsed
from test_exceptions import ORIGIN, REQUEST, fixture, owner_decides, post, settings
from test_quota import Blob


def store(azure=False):
    return Approvals.configured(azure=azure)


def edit(change, azure=False):
    """Rewrite the active record without any owner involvement."""
    state = store(azure)

    def apply(data):
        change(data["request"], state)
        return data

    state.store.update(state.key, apply, {"issued": []})


def record():
    found = {}
    edit(lambda item, _: found.update(item))
    return found


def forge(item, state, *, key=OWNER, nonce="chosen-by-writer", **signing):
    item.update(status="approved", nonce=nonce)
    item["assertion"] = key.assertion(encode(state.challenge(item)), **signing)


def resign(item, state, response):
    forge(item, state)
    signature = bytearray(base64url_to_bytes(item["assertion"]["response"]["signature"]))
    signature[-3] ^= 1
    response(item["assertion"]["response"], encode(bytes(signature)))


FORGERIES = {
    "status only": lambda item, state: item.update(status="approved"),
    "empty assertion": lambda item, state: item.update(status="approved", nonce="n", assertion={}),
    "assertion is not an object": lambda item, state: item.update(status="approved", nonce="n", assertion="approved"),
    "flipped signature bit": lambda item, state: resign(item, state, lambda r, s: r.update(signature=s)),
    "malformed DER signature": lambda item, state: resign(item, state, lambda r, s: r.update(signature=encode(b"0\x00"))),
    "invalid base64": lambda item, state: resign(item, state, lambda r, s: r.update(signature="*")),
    "attacker's own key": lambda item, state: forge(item, state, key=TestKey()),
    "owner key without UV": lambda item, state: forge(item, state, uv=False),
    "owner key without UP": lambda item, state: forge(item, state, up=False),
    "other origin": lambda item, state: forge(item, state, origin="https://other.example.org"),
    "other RP ID": lambda item, state: forge(item, state, rp="other.example.org"),
    "registration ceremony": lambda item, state: forge(item, state, kind="webauthn.create"),
    "nonce removed": lambda item, state: (forge(item, state), item.pop("nonce")),
    "nonce replaced": lambda item, state: (forge(item, state), item.update(nonce="another")),
    "other credential ID": lambda item, state: (forge(item, state), item["assertion"].update(
        id=encode(bytes(32)), rawId=encode(bytes(32)))),
    "oversized": lambda item, state: (forge(item, state), item["assertion"].update(
        clientExtensionResults={"x": "y" * 9000})),
}


class Assertions(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(self.tmp), clear=True))
        self.env["MAIL_ATTACHMENT_ORIGINALS"] = "true"
        self.provider = fixture()
        self.provider.messages["a"] = Message("a", "Receipt", "desk@example.org",
                                              date=datetime.now(timezone.utc).isoformat(),
                                              attachments=[Attachment("bill.csv", "text/csv", CSV)])
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(self.provider, Policy.from_env())))
        self.enterContext(patch("guard.documents.convert", side_effect=parsed))

    def fresh(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.env["MAIL_APPROVAL_DB"] = str(Path(folder) / "approval.sqlite")
        self.provider.calls.clear()

    def history(self, principal=None):
        status, item = post("prepare_exception", principal, **REQUEST)
        self.assertEqual(status, 200)
        return item

    def original(self):
        attachment = post("read", message_id="a")[1]["attachments"][0]["attachment_id"]
        status, item = post("prepare_attachment", message_id="a", attachment_id=attachment)
        self.assertEqual(status, 200)
        self.provider.calls.clear()  # preparing reads the file to bind its digest
        return item

    def test_stored_approval_without_valid_owner_signature_grants_nothing(self):
        for name, forgery in FORGERIES.items():
            for operation in ("history", "attachment"):
                with self.subTest(forgery=name, operation=operation):
                    self.fresh()
                    item = self.history() if operation == "history" else self.original()
                    edit(forgery)
                    self.assertEqual(record()["status"], "approved")
                    route = "exception_status" if operation == "history" else "attachment_status"
                    for _ in range(2):
                        self.assertEqual(post(route, request_id=item["request_id"]), (200, {"status": "denied"}))
                    self.assertFalse(self.provider.calls)
                    self.assertNotIn("assertion", record())

    def test_pre_signature_changes_cannot_redirect_or_extend_an_issued_request(self):
        for prepare, route in ((self.history, "exception_status"), (self.original, "attachment_status")):
            for field in ("caller", "expires", "scope", "code"):
                with self.subTest(route=route, field=field), patch("time.time", return_value=int(time.time())) as clock:
                    self.fresh()
                    request = prepare()
                    caller = "different" if field == "caller" else "synthetic"

                    def change(item, state):
                        if field == "caller":
                            item["caller"] = digest(["local", caller])
                        elif field == "expires":
                            item["expires"] += 60
                        elif field == "scope":
                            item["scope"]["subject"] = "Changed"
                        else:
                            item["code"] = "ABCDEFGH" if item["code"] != "ABCDEFGH" else "HGFEDCBA"
                        # Even an authentic passkey response to this modified record
                        # cannot replace the guard's original issuance.
                        forge(item, state)

                    edit(change)
                    if field == "expires":
                        clock.return_value += 301
                    raw = json.dumps(dict(request_id=request["request_id"])).encode()
                    self.assertEqual(dispatch(route, raw, local_id=caller), (200, {"status": "denied"}))
                    self.assertFalse(self.provider.calls)

    def test_review_and_deduplication_reject_untrusted_pending_state(self):
        for field in ("caller", "expires"):
            with self.subTest(field=field):
                self.fresh()
                request = self.history()
                caller = "another" if field == "caller" else "synthetic"
                replacement = digest(["local", caller]) if field == "caller" else record()["expires"] + 30
                edit(lambda item, _: item.update({field: replacement}))
                with self.assertRaises(Unavailable):
                    owner_decides(request["user_code"])
                self.assertEqual(dispatch("prepare_exception", json.dumps(REQUEST).encode(), local_id=caller)[0], 404)
                self.assertFalse(self.provider.calls)

    def test_valid_signature_cannot_move_to_another_operation(self):
        def changed(change, route="exception_status", caller="synthetic"):
            self.fresh()
            item = self.history()
            owner_decides(item["user_code"])
            edit(change)
            status = dispatch(route, json.dumps(dict(request_id=item["request_id"])).encode(), local_id=caller)
            self.assertEqual(status, (200, {"status": "denied"}))
            self.assertFalse(self.provider.calls)
            return item

        with self.subTest("other request"):
            self.fresh()
            first = self.history()
            owner_decides(first["user_code"])
            signed = record()
            self.assertEqual(post("exception_status", request_id=first["request_id"])[1]["status"], "completed")
            second = self.history()
            self.assertNotEqual(first["request_id"], second["request_id"])
            edit(lambda item, _: item.update(status="approved", nonce=signed["nonce"], assertion=signed["assertion"]))
            self.assertEqual(post("exception_status", request_id=second["request_id"])[1], {"status": "denied"})
            self.assertEqual(len(self.provider.calls), 1)
        with self.subTest("other subject"):
            changed(lambda item, _: item["scope"].update(subject="Faktura"))
        with self.subTest("more messages"):
            changed(lambda item, _: item["scope"].update(max_results=1))
        with self.subTest("history to file"):
            changed(lambda item, _: item["scope"].update(operation="attachment"), route="attachment_status")
        with self.subTest("other caller"):
            item = changed(lambda item, _: item.update(caller=digest(["local", "attacker"])), caller="attacker")
            self.assertEqual(post("exception_status", request_id=item["request_id"])[0], 404)
        with self.subTest("later expiry"):
            now = int(time.time())
            with patch("time.time", return_value=now) as clock:
                self.fresh()
                item = self.history()
                owner_decides(item["user_code"])
                edit(lambda current, _: current.update(expires=current["expires"] + 600))
                clock.return_value = now + 400
                self.assertEqual(post("exception_status", request_id=item["request_id"])[1], {"status": "denied"})
            self.assertFalse(self.provider.calls)
        with self.subTest("other mailbox"):
            self.fresh()
            item = self.history()
            owner_decides(item["user_code"])
            copied = record()
            other = Approvals(store().store, "other", ORIGIN)
            other.store.update(other.key, lambda _: dict(issued=[], request=copied), {"issued": []})
            with patch.dict(self.env, MAIL_MAILBOX_ID="other"):
                self.assertEqual(post("exception_status", request_id=item["request_id"])[1], {"status": "denied"})
            self.assertFalse(self.provider.calls)
        with self.subTest("file to history"):
            self.fresh()
            item = self.original()
            owner_decides(item["user_code"])
            self.assertEqual(post("exception_status", request_id=item["request_id"])[0], 404)
            edit(lambda current, _: current["scope"].pop("operation"))
            self.assertEqual(post("exception_status", request_id=item["request_id"])[1], {"status": "denied"})
            self.assertFalse(self.provider.calls)

    def test_guard_trusts_only_its_own_pinned_key(self):
        other = TestKey()
        for signer, pinned, expected in ((OWNER, other, "denied"), (other, OWNER, "denied"), (other, other, "completed")):
            with self.subTest(signer=signer is OWNER, pinned=pinned is OWNER), patch.dict(self.env, pinned.guard_settings()):
                self.fresh()
                for operation in ("history", "attachment"):
                    item = self.history() if operation == "history" else self.original()
                    route = "exception_status" if operation == "history" else "attachment_status"
                    self.provider.calls.clear()
                    owner_decides(item["user_code"], key=signer)
                    result = post(route, request_id=item["request_id"])[1]
                    self.assertEqual(result["status"], expected)
                    self.assertEqual(bool(self.provider.calls), expected == "completed")
                    if route == "attachment_status" and expected == "completed":
                        self.assertEqual(base64.b64decode(result["attachment"]["content_base64"]), CSV)

    def test_guard_rechecks_issuance_independently_of_the_site(self):
        for prepare, route in ((self.history, "exception_status"), (self.original, "attachment_status")):
            with self.subTest(route=route):
                self.fresh()
                item = prepare()
                owner_decides(item["user_code"])
                with patch.dict(self.env, MAIL_APPROVAL_ISSUER_PRIVATE_KEY=encode(os.urandom(32))):
                    self.assertEqual(post(route, request_id=item["request_id"]), (200, {"status": "denied"}))
                self.assertFalse(self.provider.calls)

    def test_missing_or_invalid_issuance_key_never_creates_or_claims_requests(self):
        item = self.history()
        owner_decides(item["user_code"])
        for value in ("", "invalid", "A" * 42 + "!"):
            with self.subTest(value=value), patch.dict(self.env, MAIL_APPROVAL_ISSUER_PRIVATE_KEY=value):
                self.assertEqual(post("policy")[0], 503)
                with self.assertLogs(level="ERROR"):
                    self.assertEqual(post("prepare_exception", **REQUEST)[0], 503)
                    self.assertEqual(post("exception_status", request_id=item["request_id"])[0], 503)
                self.assertEqual(record()["status"], "approved")
                self.assertFalse(self.provider.calls)

    def test_missing_invalid_or_unavailable_verifier_fails_closed(self):
        valid = OWNER.guard_settings()
        variants = {
            "missing": {}, "empty": dict(MAIL_APPROVAL_CREDENTIAL_ID="", MAIL_APPROVAL_PUBLIC_KEY=""),
            "only ID": dict(MAIL_APPROVAL_CREDENTIAL_ID=valid["MAIL_APPROVAL_CREDENTIAL_ID"]),
            "not base64url": dict(valid, MAIL_APPROVAL_CREDENTIAL_ID="a+b/c"),
            "not COSE": dict(valid, MAIL_APPROVAL_PUBLIC_KEY=encode(b"\x01")),
            "incomplete EC key": dict(valid, MAIL_APPROVAL_PUBLIC_KEY="pQECAyYgASFYIAAA"),
            "ID over 1023 bytes": dict(valid, MAIL_APPROVAL_CREDENTIAL_ID=encode(bytes(1024))),
        }
        for name, keys in variants.items():
            for feature in ("history", "attachment"):
                with self.subTest(variant=name, feature=feature):
                    self.fresh()
                    for setting in valid:
                        self.env.pop(setting, None)
                    self.env.update(keys)
                    if feature == "attachment":
                        self.env["MAIL_EXCEPTIONS"] = "false"
                    prepare = (("prepare_exception", REQUEST) if feature == "history" else
                               ("prepare_attachment", dict(message_id="a", attachment_id="x" * 40)))
                    self.assertEqual(post("policy"), (503, {"error": "Policy unavailable."}))
                    with self.assertLogs(level="ERROR") as logs:
                        status = post(prepare[0], **prepare[1])
                    self.assertEqual(status, (503, {"error": "Approval unavailable. No access granted."}))
                    self.assertIn("Pinned approval passkey required" if name in ("missing", "empty", "only ID")
                                  else "Invalid pinned approval passkey", logs.output[0])
                    self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
                    self.env["MAIL_EXCEPTIONS"] = "true"
        self.env.update(valid)
        self.assertEqual(post("policy")[0], 200)
        with patch.dict(self.env, MAIL_APPROVAL_CREDENTIAL_ID=encode(bytes(1023))):
            self.assertEqual(post("policy")[0], 200)

        self.fresh()
        item = self.history()
        owner_decides(item["user_code"])
        for broken in (dict(MAIL_APPROVAL_PUBLIC_KEY=""), None):
            with self.subTest(broken=broken or "library"), self.assertLogs(level="ERROR") as logs:
                with patch.dict(self.env, broken or {}), \
                        patch.dict(sys.modules, {} if broken else {"webauthn": None, "webauthn.helpers": None}):
                    self.assertEqual(post("exception_status", request_id=item["request_id"])[0], 503)
                self.assertIn("Pinned approval passkey required" if broken else "WebAuthn library unavailable",
                              logs.output[0])
                self.assertEqual(record()["status"], "approved")
                self.assertFalse(self.provider.calls)
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")

        for setting in valid:
            self.env.pop(setting)
        self.env.pop("MAIL_APPROVAL_ISSUER_PRIVATE_KEY")
        self.env.update(MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="false")
        self.assertEqual(post("policy")[0], 200)
        self.assertEqual(post("prepare_exception", **REQUEST)[0], 404)
        self.assertEqual(post("search", query="Pobyt")[0], 200)

    def test_verifier_failure_is_an_outage_not_a_decision(self):
        item = self.history()
        owner_decides(item["user_code"])
        with patch("webauthn.verify_authentication_response", side_effect=RuntimeError("private")), \
                self.assertLogs(level="ERROR") as logs:
            status = post("exception_status", request_id=item["request_id"])
        self.assertEqual(status, (502, {"error": "Mail service unavailable."}))
        self.assertNotIn("private", str(logs.output))
        self.assertEqual(record()["status"], "approved")
        self.assertFalse(self.provider.calls)
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")

    def test_concurrent_replicas_never_honor_a_forged_record(self):
        self.env["MAIL_APPROVAL_BLOB_URL"] = "https://example.blob.core.windows.net/decisions"
        remote = Blob()
        with patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=remote):
            item = self.history("first")
            edit(lambda current, state: forge(current, state, key=TestKey()), azure=True)
            with ThreadPoolExecutor(4) as pool:
                outcomes = list(pool.map(lambda _: post("exception_status", "first", request_id=item["request_id"]),
                                         range(8)))
        self.assertEqual(outcomes, [(200, {"status": "denied"})] * 8)
        self.assertFalse(self.provider.calls)

    def test_lost_conditional_write_discards_the_verified_grant(self):
        self.env["MAIL_APPROVAL_BLOB_URL"] = "https://example.blob.core.windows.net/decisions"
        remote = Blob()

        def conflict(req, timeout):
            if req.get_method() == "PUT" and json.loads(req.data)["request"]["status"] == "consumed":
                version, raw = remote.data[req.full_url]
                state = json.loads(raw)
                state["request"]["status"] = "denied"
                remote.data[req.full_url] = (version + 1, json.dumps(state).encode())
            return remote(req, timeout)

        with patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=conflict):
            item = self.history("first")
            owner_decides(item["user_code"], azure=True)
            self.assertEqual(post("exception_status", "first", request_id=item["request_id"]),
                             (200, {"status": "denied"}))
        self.assertFalse(self.provider.calls)

    def test_store_rollback_limit_is_same_caller_same_operation_until_signed_expiry(self):
        # Single use relies on the store. A writer who restores the approved
        # record can repeat only this operation for the same caller before
        # the signed deadline; nothing else in the guard can detect the rollback.
        database = Path(self.env["MAIL_APPROVAL_DB"])
        now = int(time.time())
        with patch("time.time", return_value=now) as clock:
            item = self.history()
            owner_decides(item["user_code"])
            snapshot = database.read_bytes()
            key = dict(request_id=item["request_id"])
            self.assertEqual(post("exception_status", **key)[1]["status"], "completed")
            self.assertEqual(post("exception_status", **key)[1], {"status": "consumed"})
            database.write_bytes(snapshot)
            self.assertEqual(post("exception_status", **key)[1]["status"], "completed")
            database.write_bytes(snapshot)
            self.assertEqual(dispatch("exception_status", json.dumps(key).encode(), local_id="other")[0], 404)
            database.write_bytes(snapshot)
            clock.return_value = now + 300
            self.assertEqual(post("exception_status", **key)[1], {"status": "expired"})
        self.assertEqual(len(self.provider.calls), 2)


if __name__ == "__main__":
    unittest.main()
