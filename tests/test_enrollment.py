"""The guard pins only the first independently verified passkey, without a mail operation."""

import json
import os
import secrets
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from tests.authenticator import GOOGLE, OWNER, GoogleIssuer, TestKey, enrollment, login
from approval_kit.proof import encode
from guard.approval import enrollment_response, trust
from guard.service import Guard, Policy
from tests.test_exceptions import REQUEST, fixture, google, post, settings
from tests.test_quota import Blob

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

    def sync(self, fields, *, azure=False, diagnostic_id=None):
        return enrollment_response(json.dumps(fields).encode(), azure=azure, diagnostic_id=diagnostic_id)

    def trust(self):
        return trust(azure=False)

    def pinned(self):
        trust = self.trust()
        return (trust.store.read(trust.key) or {}).get("credential")

    def check_event(self, record, stage, outcome, status, diagnostic_id=None):
        self.assertEqual(record.levelname, "WARNING")
        self.assertIsNone(record.exc_info)
        self.assertIsNone(record.stack_info)
        line = record.getMessage()
        self.assertEqual(line.splitlines(), [line])
        event = json.loads(line)
        elapsed = event.pop("duration_ms")
        self.assertIs(type(elapsed), int)
        self.assertGreaterEqual(elapsed, 0)
        self.assertEqual(event, dict(event="approval.enrollment", component="guard", diagnostic_id=diagnostic_id,
                                     stage=stage, outcome=outcome, http_status=status))
        return elapsed

    def test_confirmation_requires_acknowledged_private_write(self):
        self.env["MAIL_APPROVAL_TRUST_BLOB_URL"] = "https://example.blob.core.windows.net/trust"
        remote = Blob()
        correlation = secrets.token_hex(16)

        def lost_ack(req, timeout):
            response = remote(req, timeout)
            if req.data and "credential" in json.loads(req.data):
                raise TimeoutError("private " + req.full_url)
            return response

        with patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=remote), self.assertLogs(level="WARNING") as logs:
            with patch("guard.approval.time") as clock:
                clock.monotonic_ns.side_effect = [7_000_000, 30_999_999]
                status, start = self.sync(login(), azure=True, diagnostic_id=correlation)
            self.assertEqual(status, 200)
            draft = enrollment(OWNER, start["issuer"], start["challenge"])
            with patch("guard.quota.open_request", side_effect=lost_ack):
                self.assertEqual(self.sync(draft, azure=True, diagnostic_id=correlation),
                                 (503, {"error": "Enrollment unavailable."}))
            self.assertEqual(trust(azure=True).anchor()["credential_id"], encode(OWNER.raw_id))
            status, credential = self.sync(draft, azure=True, diagnostic_id=correlation)
            self.assertEqual(status, 200)
            self.assertEqual(self.sync(login(), azure=True), (200, credential))
            self.assertEqual(self.sync(dict(draft, id_token="not a token"), azure=True)[0], 403)
        challenge, uncertain, confirmed, existing, rejected = logs.records
        self.assertEqual(self.check_event(challenge, "login_sync", "challenge", 200, correlation), 23)
        self.check_event(uncertain, "register_sync", "dependency_error", 503, correlation)
        self.check_event(confirmed, "register_sync", "confirmed", 200, correlation)
        self.check_event(existing, "login_sync", "existing", 200)
        self.check_event(rejected, "register_sync", "rejected", 403)

    def test_diagnostic_id_never_required_echoed_or_normalized(self):
        request = login()
        valid = "0123456789abcdef" * 2
        invalid = (None, valid.upper(), " " + valid, valid + "\n", valid[:-1], valid + "0",
                   valid + "," + valid, "g" * 32, "\u0660" * 32, "private@example.org")
        with self.assertLogs(level="WARNING") as logs:
            status, start = self.sync(request, diagnostic_id=valid)
            self.assertEqual(status, 200)
            self.assertEqual(set(start), {"issuer", "challenge", "expires"})
            for value in invalid:
                self.assertEqual(self.sync(request, diagnostic_id=value), (200, start))
        self.assertEqual(len(logs.records), len(invalid) + 1)
        self.check_event(logs.records[0], "login_sync", "challenge", 200, valid)
        for record in logs.records[1:]:
            self.check_event(record, "login_sync", "challenge", 200)

    def test_invalid_input_and_configuration_do_not_log_private_values(self):
        with self.assertLogs(level="WARNING") as logs:
            self.assertEqual(self.sync(dict(login(), stage="private\ninjection"))[0], 400)
            self.assertEqual(self.sync({"id_token": "private" * 3000})[0], 413)
            del self.env["MAIL_APPROVAL_OWNER"]
            self.assertEqual(self.sync(login())[0], 503)
        invalid, oversized, error = logs.records
        self.check_event(invalid, "request", "invalid", 400)
        self.check_event(oversized, "request", "invalid", 413)
        self.check_event(error, "login_sync", "error", 503)

    def test_logging_outage_does_not_change_enrollment(self):
        start = self.trust().sync(**login())
        draft = enrollment(OWNER, start["issuer"], start["challenge"])
        with patch("guard.approval.LOGGER.warning", side_effect=OSError("private")):
            self.assertEqual(self.sync(dict(draft, id_token="invalid"))[0], 403)
            self.assertIsNone(self.pinned())
            status, result = self.sync(draft)
        self.assertEqual(status, 200)
        self.assertEqual(result["public_key"], self.pinned()["public_key"])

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
            "bound to another origin": dict(origin="https://other.example.org"),
        }
        for name, options in variants.items():
            with self.subTest(login=name):
                self.assertEqual(self.sync(login(**options))[0], 403)
        self.assertIsNone(self.trust().store.read(self.trust().key))
        variants.update({
            "other application": dict(app_id="other"),
            "other owner": dict(owner="other"),
            "other audience": dict(audience="other"),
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
        self.assertEqual(record["credential_id"], encode(OWNER.raw_id))
        self.assertEqual(self.trust().store.read(self.trust().key)["identity"], ["https://accounts.google.com", "owner-sub"])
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
            with self.assertLogs(level="WARNING") as logs:
                self.assertEqual(self.sync(fields)[0], 429)
            limited, = logs.records
            self.check_event(limited, "login_sync", "limited", 429)
            self.assertEqual(keys.call_count, 20)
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
        self.assertEqual(self.trust().anchor()["public_key"], encode(winner.cose))

    def test_key_outage_stores_no_proof_and_challenge_expires(self):
        start = self.trust().sync(**login())
        draft = enrollment(OWNER, start["issuer"], start["challenge"])
        with patch("approval_kit.proof.fetch", side_effect=OSError("private")), \
                self.assertLogs(level="WARNING") as logs:
            self.assertEqual(self.sync(draft), (503, {"error": "Enrollment unavailable."}))
        outage, = logs.records
        self.check_event(outage, "register_sync", "dependency_error", 503)
        self.assertNotIn(draft["id_token"].encode(), Path(self.env["MAIL_APPROVAL_TRUST_DB"]).read_bytes())
        with patch("time.time", return_value=start["expires"]):
            self.assertEqual(self.sync(enrollment(OWNER, start["issuer"], start["challenge"]))[0], 403)
        self.assertIsNone(self.pinned())
        self.assertEqual(self.sync(draft)[0], 200)

    def test_registration_needs_no_request_mail_or_approval_backend(self):
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="false")
        del self.env["MAIL_APPROVAL_API_TOKEN_FILE"]
        with patch("approval_kit.client.fetch") as backend, patch("guard.http.configured") as provider:
            status, start = self.sync(login())
            self.assertEqual(status, 200)
            self.assertEqual(self.sync(enrollment(OWNER, start["issuer"], start["challenge"]))[0], 200)
            self.assertEqual(post("prepare_exception", **REQUEST)[0], 404)
            policy = post("policy")[1]
            self.assertFalse(policy["exceptions"]["enabled"] or policy["attachment_originals"])
            backend.assert_not_called()
            provider.assert_not_called()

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

    def test_active_storage_and_credential_modes_are_required(self):
        self.env.update(MAIL_APPROVAL_API_RESOURCE="api://00000000-0000-0000-0000-000000000001")
        self.assertEqual(post("policy")[0], 200)
        self.assertEqual(post("policy", "caller")[0], 503)
        self.env.update(MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust")
        self.env.pop("MAIL_APPROVAL_TRUST_DB")
        self.assertEqual(post("policy")[0], 503)
        self.assertEqual(post("policy", "caller")[0], 200)
        self.env.pop("MAIL_APPROVAL_API_RESOURCE")
        self.assertEqual(post("policy", "caller")[0], 503)


if __name__ == "__main__":
    unittest.main()
