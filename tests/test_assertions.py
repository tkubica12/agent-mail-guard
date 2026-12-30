"""The Kit's approval is evidence, not the guard's grant."""

import json
import os
import tempfile
import time
import unittest
from copy import deepcopy
from unittest.mock import patch

from approval_kit.proof import challenge_for, encode
from tests.authenticator import OWNER, TestKey
from guard.approval import client
from guard.service import Guard, Policy
from tests.test_exceptions import Kit, ORIGIN, REQUEST, fixture, google, post, settings
from tests.test_quota import Blob


class Assertions(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(tmp), clear=True))
        self.enterContext(google())
        self.kit = Kit(self, tmp)
        self.provider = fixture()
        self.enterContext(patch("guard.http.configured", side_effect=lambda **_: Guard(self.provider, Policy.from_env())))

    def approved(self, caller=None):
        status, item = post("prepare_exception", caller, **REQUEST)
        self.assertEqual(status, 200)
        self.kit.decide(item["user_code"], azure=caller is not None)
        return dict(request_id=item["request_id"])

    def check_evidence(self, variants):
        key = self.approved()
        api = client(azure=False)
        snapshot = api.trust.store.read(api.key)["evaluation"]
        now = time.time()
        for name, transform in variants.items():
            def change_reply(*args, **kwargs):
                reply = self.kit.call(*args, **kwargs)
                if reply.get("decision") is True:
                    evidence = reply["context"]
                    evidence["proof"] = transform(deepcopy(snapshot), evidence["proof"])
                return reply

            with self.subTest(name=name), patch("time.time", return_value=now):
                self.kit.fetch.side_effect = change_reply
                self.assertEqual(post("exception_status", **key), (404, {"error": "Request unavailable. No access granted."}))
                self.assertFalse(self.provider.calls)
                self.assertEqual(api.trust.store.read(api.key)["evaluation"], snapshot)
            now = api.trust.store.read(api.key)["next_poll"]
        self.kit.fetch.side_effect = self.kit.call
        with patch("time.time", return_value=now):
            status, result = post("exception_status", **key)
            self.assertEqual((status, result["status"]), (200, "approved"))
            self.assertIn("grant", result)
            self.assertNotIn("proof", result)
            self.assertEqual(post("exception_status", **key), (200, {"status": "consumed"}))
            code, found = post("exception_search", grant_id=result["grant"]["grant_id"], query="Pobyt")
            self.assertEqual((code, found["count"]), (200, 1))
        self.assertEqual(len(self.provider.calls), 1)

    def test_remote_allow_still_requires_guard_pinned_key_origin_and_user_verification(self):
        def ceremony(key=OWNER, **options):
            def replace(evaluation, proof):
                challenge = encode(challenge_for(ORIGIN, evaluation, proof["nonce"]))
                return dict(proof, assertion=key.assertion(challenge, **options))
            return replace

        self.check_evidence({
            "no proof": lambda evaluation, proof: None,
            "missing assertion": lambda evaluation, proof: {"nonce": proof["nonce"]},
            "other key": ceremony(TestKey()),
            "wrong origin": ceremony(origin="https://other.example.org"),
            "wrong RP": ceremony(rp="other.example.org"),
            "no UV": ceremony(uv=False),
            "no presence": ceremony(up=False),
            "wrong ceremony": ceremony(kind="webauthn.create"),
            "different review": lambda evaluation, proof: dict(proof, nonce=encode(bytes(32))),
        })

    def test_owner_signature_for_different_history_application_or_identity_is_not_a_grant(self):
        def changed(path, value):
            def replace(evaluation, proof):
                target = evaluation
                for field in path[:-1]:
                    target = target[field]
                target[path[-1]] = value
                challenge = encode(challenge_for(ORIGIN, evaluation, proof["nonce"]))
                return dict(proof, assertion=OWNER.assertion(challenge))
            return replace

        parameters = ("context", "authorization_details", 0, "parameters")
        self.check_evidence({
            "caller": changed(("subject", "id"), "a" * 64),
            "mailbox": changed(("resource", "id"), "other"),
            "operation": changed(("action", "name"), "attachment"),
            "purpose": changed(("context", "purpose"), "attachment"),
            "app": changed(("context", "app_id"), "other"),
            "owner": changed(("context", "owner"), "other"),
            "audience": changed(("context", "audience"), "other"),
            "expiry": changed(("context", "expires"), int(time.time()) + 600),
            "request": changed(("context", "request_id"), "z" * 32),
            "start": changed(parameters + ("start_date",), "2023-04-01"),
            "end": changed(parameters + ("end_date",), "2023-05-13"),
            "duration": changed(parameters + ("duration_minutes",), 30),
            "searches": changed(parameters + ("max_searches",), 20),
            "reads": changed(parameters + ("max_reads",), 10),
            "previews": changed(parameters + ("max_previews",), 1),
            "reason": changed(parameters + ("reason",), "Different reason"),
            "policy": changed(parameters + ("binding",), "b" * 64),
        })

    def test_change_to_owner_or_app_configuration_never_redirects_a_grant(self):
        key = self.approved()
        api = client(azure=False)
        for field in ("APP_ID", "AUDIENCE", "OWNER", "OWNER_EMAIL", "GOOGLE_CLIENT_ID"):
            value = "other@example.org" if field == "OWNER_EMAIL" else "other"
            with self.subTest(field=field), patch.dict(self.env, {"MAIL_APPROVAL_" + field: value}):
                with patch("time.time", return_value=api.trust.store.read(api.key).get("next_poll", time.time())):
                    self.assertEqual(post("exception_status", **key)[0], 404)
                    self.assertFalse(self.provider.calls)

    def test_verification_outage_cannot_disclose_data_or_be_treated_as_consent(self):
        key = self.approved()
        with patch("approval_kit.client.verify_proof", side_effect=RuntimeError("private")), \
                self.assertLogs(level="ERROR") as logs:
            result = post("exception_status", **key)
        self.assertEqual(result[0], 502)
        self.assertNotIn("private", str((logs.output, result)))
        self.assertFalse(self.provider.calls)

    def test_lost_renewal_acknowledgement_stops_before_the_final_post(self):
        self.env.update(MAIL_APPROVAL_API_RESOURCE="api://00000000-0000-0000-0000-000000000001",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust")
        remote = Blob()

        def lost_ack(req, timeout):
            response = remote(req, timeout)
            if req.data and self.kit.fetch.called:  # The write after the approved GET.
                raise TimeoutError()
            return response

        with patch("guard.approval.managed_identity_token", return_value=self.kit.token), \
                patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=remote) as store:
            key = self.approved("first")
            self.kit.fetch.reset_mock()
            store.side_effect = lost_ack
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", "first", **key)[0], 502)
            event = json.loads(logs.records[0].getMessage())
            self.assertEqual((event["stage"], event["outcome"], event["kit_http_status"]), ("reserve", "timeout", 200))
            self.kit.fetch.assert_called_once()
            self.assertIsNone(self.kit.fetch.call_args.kwargs["data"])
            self.assertFalse(self.provider.calls)

    def test_lost_conditional_write_discards_the_verified_grant(self):
        self.env.update(MAIL_APPROVAL_API_RESOURCE="api://00000000-0000-0000-0000-000000000001",
                        MAIL_APPROVAL_TRUST_BLOB_URL="https://example.blob.core.windows.net/trust")
        remote = Blob()

        def conflict(req, timeout):
            if (req.get_method() == "PUT" and "/request-" in req.full_url
                    and json.loads(req.data).get("status") == "consumed"
                    and "evaluation" in json.loads(remote.data[req.full_url][1])):
                version, _ = remote.data[req.full_url]
                remote.data[req.full_url] = (version + 1, req.data)
            return remote(req, timeout)

        with patch("guard.approval.managed_identity_token", return_value=self.kit.token), \
                patch("guard.quota.managed_identity_token", return_value="synthetic"), \
                patch("guard.quota.open_request", side_effect=conflict):
            key = self.approved("first")
            with self.assertLogs("guard.approval") as logs:
                self.assertEqual(post("exception_status", "first", **key)[0], 404)
            event = json.loads(logs.records[0].getMessage())
            self.assertEqual((event["stage"], event["outcome"]), ("consume", "rejected"))
            self.assertEqual(post("exception_status", "first", **key), (200, {"status": "consumed"}))
        self.assertFalse(self.provider.calls)
