import json
import subprocess
import sys
import unittest
from contextlib import nullcontext
from unittest.mock import Mock, patch

from guard.gmail import GmailBackend
from guard.http import dispatch
from guard.imap import INFO, ImapBackend, _decode_id
from guard.model import StaleCursor, SyncUnavailable, UserError
from guard.service import Guard, Policy
from tests.test_providers import Mailbox, sample


class IncrementalMailbox(Mailbox):
    def __init__(self):
        super().__init__(sample().as_bytes())
        self.hits = [5, 7, 8]

    def response(self, name):
        if name == "UIDNEXT":
            return name, [str(max(self.hits) + 1).encode()]
        return super().response(name)

    def uid(self, name, *args):
        if name == "SEARCH":
            first, last = map(int, args[0].removeprefix("UID ").split(":"))
            return "OK", [" ".join(str(i) for i in self.hits if first <= i <= last).encode()]
        return super().uid(name, *args)


class Incremental(unittest.TestCase):
    def test_imap_frozen_uids_retry_and_new_window(self):
        fake = IncrementalMailbox()
        provider = ImapBackend()
        guard = Guard(provider)
        with patch.object(provider, "_connect", return_value=nullcontext(fake)):
            first = guard.sync(max_results=1)
            self.assertTrue(first["has_more"])
            self.assertEqual(_decode_id(first["emails"][0]["id"])[2], 5)
            fake.hits.extend([9, 12])
            second = guard.sync(first["next_cursor"], 1)
            self.assertEqual(second, guard.sync(first["next_cursor"], 1))
            last = guard.sync(second["next_cursor"], 3)
            self.assertFalse(last["has_more"])
            self.assertEqual([_decode_id(m["id"])[2] for m in last["emails"]], [8])
            new = guard.sync(last["next_cursor"], 2)
            self.assertEqual([_decode_id(m["id"])[2] for m in new["emails"]], [9, 12])
            self.assertEqual(guard.sync(new["next_cursor"])["count"], 0)
            fake.validity += 1
            self.assertRaises(StaleCursor, guard.sync, first["next_cursor"])
            with patch("guard.http.configured", return_value=guard):
                self.assertEqual(dispatch("sync", json.dumps({"cursor": new["next_cursor"]}).encode())[0], 409)

    def test_imap_unconfirmed_fetch_never_skips(self):
        fake = IncrementalMailbox()
        provider = ImapBackend()
        uid = fake.uid
        fake.uid = lambda cmd, *args: ("OK", []) if cmd == "FETCH" and args[1] == INFO else uid(cmd, *args)
        with patch.object(provider, "_connect", return_value=nullcontext(fake)):
            self.assertRaises(SyncUnavailable, Guard(provider).sync)

    def test_gmail_empty_intermediate_page_retry_and_overlap(self):
        provider = GmailBackend("https://example.org")
        guard = Guard(provider)
        with patch("guard.gmail.time.time", return_value=10000) as clock, \
                patch.object(provider.client, "call") as call:
            call.return_value = dict(Emails=[], NextPageToken="cursor")
            first = guard.sync(max_results=100)
            self.assertTrue(first["has_more"])
            self.assertEqual(call.call_args.args[1], {"maxResults": 25, "searchQuery": "after:0 before:9970"})
            clock.return_value = 12000
            call.return_value = dict(Emails=[dict(Id="abc", Body="Password reset")])
            second = guard.sync(first["next_cursor"])
            self.assertEqual(second, guard.sync(first["next_cursor"]))
            self.assertEqual(call.call_args.args[1]["pageToken"], "cursor")
            self.assertEqual(call.call_args.args[1]["searchQuery"], "after:0 before:9970")
            self.assertEqual(second["withheld"], 1)
            self.assertFalse(second["has_more"])
            guard.sync(second["next_cursor"])
            self.assertEqual(call.call_args.args[1]["searchQuery"], "after:9670 before:11970")
            self.assertRaises(UserError, Guard(ImapBackend()).sync, second["next_cursor"])
            self.assertRaises(UserError, guard.sync, "bad cursor")

    def test_failed_detection_does_not_commit_cursor(self):
        provider = GmailBackend("https://example.org")
        detector = Mock()
        detector.attack.side_effect = TimeoutError()
        guard = Guard(provider, Policy(), detector)
        with patch.object(provider.client, "call", return_value=dict(Emails=[dict(Id="abc", Body="Books")])), \
                patch("guard.http.configured", return_value=guard), self.assertLogs(level="ERROR"):
            status, output = dispatch("sync", b"{}")
            self.assertEqual(status, 503)
            self.assertNotIn("next_cursor", output)

    def test_simulator_offline(self):
        result = subprocess.run([sys.executable, "-m", "guard.simulate", "--label", "INBOX"],
                                input=b"Subject: Reset your password\n\nprivate", capture_output=True, check=True)
        output = json.loads(result.stdout)
        self.assertTrue(output["local_rules_only"])
        self.assertIsNone(output["result"]["body"])
        self.assertNotIn(b"private", result.stdout)
