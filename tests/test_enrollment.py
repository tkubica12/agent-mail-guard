"""The guard pins the owner's first passkey only on Google's signed confirmation; nothing replaces it.

The shared store is written here directly, as the owner site or anyone with data access to it could.
"""

import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from authenticator import GOOGLE, OWNER, GoogleIssuer, TestKey, enrollment
from guard.approval import Approvals, encode
from guard.enrollment import Trust
from guard.service import Guard, Policy
from test_exceptions import REQUEST, fixture, google, owner_decides, post, settings, shared

HOUR = 3600


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.env = self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.keys = self.enterContext(google())
        self.provider = fixture()
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(self.provider, Policy.from_env())))
        self.fresh()

    def fresh(self):
        self.env.clear()
        self.env.update(settings(self.enterContext(tempfile.TemporaryDirectory())))
        self.provider.calls.clear()

    def request(self):
        status, item = post("prepare_exception", **REQUEST)
        self.assertEqual(status, 200)
        return item

    def propose(self, key=OWNER, *, proposal=None, **options):
        state, record, _ = shared()
        proposal = proposal or enrollment(key, record["issuer"], **options)
        state.store.update(state.owner_key, lambda current: dict(current, proposal=proposal), {})
        return proposal

    def decide(self, key=OWNER, *, item=None, **options):
        """Request, optional proposal, owner's signature, then the guard's claim."""
        item = item or self.request()
        if key is not None or options:
            self.propose(key or OWNER, **options)
        owner_decides(item["user_code"], key=key or OWNER)
        return post("exception_status", request_id=item["request_id"])[1]["status"]

    def trust(self):
        return Trust.configured(Approvals.configured(azure=False), azure=False)

    def pinned(self):
        trust = self.trust()
        return (trust.store.read(trust.key) or {}).get("passkey")

    def test_only_a_google_confirmed_owner_registration_is_pinned(self):
        later = int(time.time()) - 2 * 86400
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
            "older than a day": dict(iat=later, exp=later + HOUR),
            "issued in the future": dict(iat=int(time.time()) + HOUR),
            "signed by another key": dict(google=GoogleIssuer()),
            "bound to another mailbox": dict(mailbox="other"),
            "bound to another origin": dict(origin="https://other.example.org"),
            "registration without UV": dict(ceremony=dict(uv=False)),
            "registration without UP": dict(ceremony=dict(up=False)),
            "registration for another origin": dict(ceremony=dict(origin="https://other.example.org")),
            "registration for another RP": dict(ceremony=dict(rp="other.example.org")),
            "authentication ceremony type": dict(ceremony=dict(kind="webauthn.get")),
        }
        for name, options in variants.items():
            with self.subTest(name):
                self.fresh()
                self.assertEqual(self.decide(**options), "denied")
                self.assertIsNone(self.pinned())
                self.assertIsNone(shared()[1]["proposal"])  # rejected once, not rechecked
                self.assertFalse(self.provider.calls)
        long_id = TestKey()
        long_id.raw_id = bytes(1024)
        builders = {
            "other challenge": lambda issuer: dict(enrollment(OWNER, issuer), challenge=encode(os.urandom(32))),
            "bound to another issuer key": lambda issuer: enrollment(OWNER, encode(os.urandom(32))),
            "registration not an object": lambda issuer: dict(enrollment(OWNER, issuer), registration="created"),
            "registration missing a field": lambda issuer: (p := enrollment(OWNER, issuer)) | dict(
                registration=dict(p["registration"], response={})),
            "token not a string": lambda issuer: dict(enrollment(OWNER, issuer), id_token=["token"]),
            "oversized": lambda issuer: dict(enrollment(OWNER, issuer), padding="x" * 16384),
            "credential ID over 1023 bytes": lambda issuer: enrollment(long_id, issuer),
        }
        for name, build in builders.items():
            with self.subTest(name):
                self.fresh()
                item = self.request()
                self.propose(proposal=build(shared()[1]["issuer"]))
                owner_decides(item["user_code"])
                self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "denied")
                self.assertIsNone(self.pinned())
                self.assertIsNone(shared()[1]["proposal"])
        self.fresh()
        self.assertEqual(self.decide(), "completed")
        self.assertEqual(self.pinned()["credential_id"], encode(OWNER.raw_id))

    def test_first_pinned_passkey_is_never_replaced(self):
        other = TestKey()
        self.assertEqual(self.decide(), "completed")
        record = self.pinned()
        self.assertEqual((record["credential_id"], record["sub"], record["email"]),
                         (encode(OWNER.raw_id), "owner-sub", GOOGLE.email))
        # A fully valid, Google-confirmed registration of another passkey is ignored.
        self.assertEqual(self.decide(other), "denied")
        self.assertEqual(self.pinned(), record)
        self.request()
        mirror = shared()[1]
        self.assertEqual((mirror["passkey"]["credential_id"], mirror["proposal"]), (encode(OWNER.raw_id), None))
        self.assertEqual(self.keys.call_count, 1)

        self.fresh()
        item = self.request()
        state, mirror, _ = shared()
        keys = [TestKey() for _ in range(3)]
        proposals = [enrollment(k, mirror["issuer"]) for k in keys]
        trust = self.trust()

        def race(index):
            state.store.update(state.owner_key, lambda current: dict(current, proposal=proposals[index % 3]), {})
            return trust.anchors()[1]

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(race, range(16)))
        self.assertEqual(len(set(results)), 1)
        winner = keys[[encode(k.raw_id) for k in keys].index(self.pinned()["credential_id"])]
        self.assertEqual(results[0], (winner.raw_id, winner.cose))
        for key in keys:
            if key is not winner:
                self.assertEqual(self.decide(key, item=item), "denied")
                item = self.request()
        owner_decides(item["user_code"], key=winner)
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")

    def test_unconfirmed_draft_waits_and_key_outage_changes_nothing(self):
        item = self.request()
        draft = self.propose()
        token = draft.pop("id_token")
        self.propose(proposal=draft)
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1], {"status": "pending"})
        self.assertEqual(shared()[1]["proposal"], draft)
        self.assertFalse(self.keys.called)
        self.propose(proposal=dict(draft, id_token=token))
        owner_decides(item["user_code"])
        with patch("guard.enrollment.open_request", side_effect=OSError("private")), \
                self.assertLogs(level="ERROR") as logs:
            self.assertEqual(post("exception_status", request_id=item["request_id"]),
                             (502, {"error": "Mail service unavailable."}))
        self.assertNotIn("private", str(logs.output))
        self.assertIsNone(self.pinned())
        self.assertIn("id_token", shared()[1]["proposal"])
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")
        self.assertIsNotNone(self.pinned())

    def test_reset_requires_a_new_enrollment(self):
        item = self.request()
        old = self.propose()
        owner_decides(item["user_code"])
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "completed")
        Path(self.env["MAIL_APPROVAL_TRUST_DB"]).unlink()  # the operator's reset
        item = self.request()
        self.assertIsNone(shared()[1]["passkey"])
        self.propose(proposal=old)  # the confirmation from before the reset, replayed
        owner_decides(item["user_code"])
        self.assertEqual(post("exception_status", request_id=item["request_id"])[1]["status"], "denied")
        self.assertIsNone(self.pinned())
        self.assertEqual(self.decide(), "completed")
        self.assertEqual(len(self.provider.calls), 2)

    def test_trust_store_must_be_separate(self):
        self.env.update(MAIL_APPROVAL_BLOB_URL="https://example.blob.core.windows.net/decisions",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/decisions/")
        with self.assertLogs(level="ERROR") as logs:
            self.assertEqual(post("policy")[0], 503)
            self.assertEqual(post("prepare_exception", "caller", **REQUEST)[0], 503)
        self.assertIn("Separate approval trust store required", logs.output[0])


if __name__ == "__main__":
    unittest.main()
