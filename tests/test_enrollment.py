"""The guard pins only the first independently verified passkey, without a mail operation."""

import json
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from authenticator import GOOGLE, OWNER, GoogleIssuer, TestKey, enrollment, login
from guard.approval import Approvals, encode
from guard.enrollment import Trust, enrollment_response
from guard.service import Guard, Policy
from test_exceptions import REQUEST, fixture, google, owner_decides, post, settings

HOUR = 3600


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.env = self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(google())
        self.provider = fixture()
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(self.provider, Policy.from_env())))
        self.fresh()

    def fresh(self):
        self.env.clear()
        self.env.update(settings(self.enterContext(tempfile.TemporaryDirectory())))
        self.provider.calls.clear()

    def sync(self, fields):
        return enrollment_response(json.dumps(fields).encode(), azure=False)

    def trust(self):
        return Trust.configured(Approvals.configured(azure=False), azure=False)

    def pinned(self):
        trust = self.trust()
        return (trust.store.read(trust.key) or {}).get("passkey")

    def test_only_a_google_confirmed_owner_registration_is_pinned(self):
        now = int(time.time())
        variants = {
            "other account": dict(email="other@example.org"),
            "unverified address": dict(email_verified=False),
            "no verification claim": dict(email_verified=None),
            "other client": dict(aud="other.apps.googleusercontent.com"),
            "other authorized party": dict(azp="other.apps.googleusercontent.com"),
            "other issuer": dict(iss="https://issuer.example.org"),
            "nonce for another key": dict(nonce="0" * 64),
            "no nonce": dict(nonce=None),
            "no subject": dict(sub=None),
            "empty subject": dict(sub=""),
            "blank subject": dict(sub=" "),
            "too old but unexpired": dict(iat=now - 301, exp=now + HOUR),
            "fresh but expired": dict(iat=now - 45, exp=now - 1),
            "issued in the future": dict(iat=int(time.time()) + HOUR),
            "bound to another mailbox": dict(mailbox="other"),
            "bound to another origin": dict(origin="https://other.example.org"),
        }
        for name, options in variants.items():
            with self.subTest(login=name):
                self.assertEqual(self.sync(login(**options))[0], 403)
        self.assertIsNone(self.trust().store.read(self.trust().key))
        variants.update({
            "signed by another key": dict(google=GoogleIssuer()),
            "changed subject": dict(sub="other-sub"),
            "registration without UV": dict(ceremony=dict(uv=False)),
            "registration without UP": dict(ceremony=dict(up=False)),
            "registration for another origin": dict(ceremony=dict(origin="https://other.example.org")),
            "registration for another RP": dict(ceremony=dict(rp="other.example.org")),
            "authentication ceremony type": dict(ceremony=dict(kind="webauthn.get")),
        })
        for name, options in variants.items():
            with self.subTest(name):
                self.fresh()
                start = self.trust().sync(**login())
                proof = enrollment(OWNER, start["issuer"], start["challenge"], **options)
                self.assertEqual(self.sync(proof)[0], 403)
                self.assertIsNone(self.pinned())
                self.assertFalse(self.provider.calls)
        long_id = TestKey()
        long_id.raw_id = bytes(1024)
        self.fresh()
        start = self.trust().sync(**login())
        issuer, challenge = start["issuer"], start["challenge"]
        valid = enrollment(OWNER, issuer, challenge)
        other_id = encode(TestKey().raw_id)
        malformed = {
            "different challenge": (403, dict(valid, challenge=encode(os.urandom(32)))),
            "not Guard's challenge": (403, enrollment(OWNER, issuer, encode(os.urandom(32)))),
            "wrong issuer": (403, enrollment(OWNER, encode(os.urandom(32)), challenge)),
            "not an object": (400, dict(valid, registration="created")),
            "missing a field": (403, dict(valid, registration=dict(valid["registration"], response={}))),
            "different attested ID": (403, dict(valid, registration=dict(valid["registration"],
                                                                          id=other_id, rawId=other_id))),
            "not a string": (403, dict(valid, id_token=["token"])),
            "oversized": (413, dict(valid, padding="x" * 16384)),
            "credential ID over 1023 bytes": (403, enrollment(long_id, issuer, challenge)),
            "mail input": (400, dict(valid, message_id="id")),
            "replacement key": (400, dict(valid, public_key=encode(TestKey().cose))),
            "substituted registration": (403, dict(valid, registration=TestKey().assertion(challenge, enroll=True))),
        }
        for name, (status, fields) in malformed.items():
            with self.subTest(name):
                self.assertEqual(self.sync(fields)[0], status)
                self.assertIsNone(self.pinned())
        self.assertEqual(self.sync(valid)[0], 200)
        self.assertEqual(self.pinned()["credential_id"], encode(OWNER.raw_id))
        self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
        self.assertFalse(self.provider.calls)

    def test_first_pinned_passkey_is_never_replaced(self):
        request = login()
        status, start = self.sync(request)
        self.assertEqual(status, 200)
        self.assertEqual(self.sync(request), (200, start))
        original = enrollment(OWNER, start["issuer"], start["challenge"])
        status, key = self.sync(original)
        self.assertEqual(status, 200)
        self.assertEqual(set(key), {"issuer", "credential_id", "public_key"})
        record = self.pinned()
        self.assertEqual((record["credential_id"], record["sub"], record["email"]),
                         (encode(OWNER.raw_id), "owner-sub", GOOGLE.email))
        self.assertEqual(self.sync(enrollment(TestKey(), start["issuer"], start["challenge"]))[0], 403)
        self.assertEqual(self.sync(original), (200, key))
        self.assertEqual(self.sync(login()), (200, key))
        self.assertEqual(self.sync(login(sub="changed"))[0], 403)
        self.assertEqual(self.pinned(), record)

    def test_enrollment_limit_precedes_jwks_and_is_separate_from_mail(self):
        now = int(time.time())
        with patch("time.time", return_value=now) as clock, google() as keys:
            fields = login()
            for _ in range(20):
                self.assertEqual(self.sync(fields)[0], 200)
            self.assertEqual(self.sync(fields)[0], 429)
            self.assertEqual(keys.call_count, 20)
            self.assertFalse(Path(self.env["MAIL_APPROVAL_DB"]).exists())
            clock.return_value += 60
            self.assertEqual(self.sync(fields)[0], 200)
        self.assertFalse(self.provider.calls)

    def test_competing_confirmations_only_return_the_winner(self):
        self.fresh()
        start = self.trust().sync(**login())
        keys = [TestKey() for _ in range(3)]
        proposals = [enrollment(k, start["issuer"], start["challenge"]) for k in keys]

        def race(index):
            return self.sync(proposals[index % 3])

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(race, range(16)))
        winner = keys[[encode(k.raw_id) for k in keys].index(self.pinned()["credential_id"])]
        for index, (status, result) in enumerate(results):
            if keys[index % 3] is winner:
                self.assertEqual((status, result["public_key"]), (200, encode(winner.cose)))
            else:
                self.assertEqual(status, 403)
        for key in keys:
            item = post("prepare_exception", **REQUEST)[1]
            owner_decides(item["user_code"], key=key)
            self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"],
                             "completed" if key is winner else "denied")

    def test_key_outage_stores_no_proof_and_challenge_expires(self):
        start = self.trust().sync(**login())
        draft = enrollment(OWNER, start["issuer"], start["challenge"])
        with patch("guard.enrollment.open_request", side_effect=OSError("private")), \
                self.assertLogs(level="ERROR") as logs:
            self.assertEqual(self.sync(draft), (503, {"error": "Enrollment unavailable."}))
        self.assertNotIn("private", str(logs.output))
        self.assertNotIn(draft["id_token"].encode(), Path(self.env["MAIL_APPROVAL_TRUST_DB"]).read_bytes())
        with patch("time.time", return_value=start["expires"]):
            self.assertEqual(self.sync(enrollment(OWNER, start["issuer"], start["challenge"]))[0], 403)
        self.assertIsNone(self.pinned())
        self.assertEqual(self.sync(draft)[0], 200)

    def test_mail_claim_never_adopts_shared_registration(self):
        trust = self.trust()
        start = trust.sync(**login())
        proposal = enrollment(OWNER, start["issuer"], start["challenge"])
        state = trust.approvals
        state.store.update(state.owner_key, lambda _: dict(proposal=proposal), {})
        item = post("prepare_exception", **REQUEST)[1]
        issuer, _ = trust.anchors()
        review = state.review(item["user_code"], "owner", issuer)
        state.decide("owner", review["challenge"], True, issuer, OWNER.assertion(review["challenge"]))
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "denied")
        self.assertIsNone(self.pinned())
        self.assertFalse(self.provider.calls)

    def test_reset_requires_a_new_enrollment(self):
        start = self.trust().sync(**login())
        old = enrollment(OWNER, start["issuer"], start["challenge"])
        self.assertEqual(self.sync(old)[0], 200)
        Path(self.env["MAIL_APPROVAL_TRUST_DB"]).unlink()  # the operator's reset
        fresh = self.trust().sync(**login())
        self.assertNotEqual(fresh["issuer"], start["issuer"])
        self.assertEqual(self.sync(old)[0], 403)
        self.assertIsNone(self.pinned())
        self.assertEqual(self.sync(enrollment(OWNER, fresh["issuer"], fresh["challenge"]))[0], 200)

    def test_trust_store_must_be_separate(self):
        self.env.update(MAIL_APPROVAL_BLOB_URL="https://example.blob.core.windows.net/decisions",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/decisions/")
        self.assertEqual(post("policy")[0], 200)  # local mode ignores Blob settings
        with self.assertLogs(level="ERROR") as logs:
            self.assertEqual(post("policy", "caller")[0], 503)
            self.assertEqual(post("prepare_exception", "caller", **REQUEST)[0], 503)
        self.assertIn("Separate approval trust store required", logs.output[0])
        self.env.pop("MAIL_APPROVAL_TRUST_BLOB_URL")
        self.assertEqual(post("policy", "caller")[0], 503)
        self.env.update(MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust")
        self.env.pop("MAIL_APPROVAL_TRUST_DB")
        self.assertEqual(post("policy")[0], 503)
        self.assertEqual(post("policy", "caller")[0], 200)


if __name__ == "__main__":
    unittest.main()
