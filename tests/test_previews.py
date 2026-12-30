"""Explicit file selection: synthetic messages and an offline converter."""

import base64
import json
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from guard.gmail import GmailBackend
from guard.model import Attachment, NotFound, UserError
from guard.service import Guard, Policy
from tests.test_documents import CSV, parsed, pdf, sample_guard, word, workbook, zipped
from tests.test_exceptions import post
from tests.test_policy import PAN, RC


def inventory(guard):
    return [f["attachment_id"] for f in guard.read("test")["attachments"]]


class Previews(unittest.TestCase):
    def setUp(self):
        self.env = self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.convert = self.enterContext(patch("guard.documents.convert", side_effect=parsed))

    def test_strict_selection_and_policy(self):
        provider = sample_guard(("bill.csv", CSV)).provider
        self.enterContext(patch("guard.http.configured", side_effect=lambda: Guard(provider, Policy.from_env())))
        args = dict(message_id="test", attachment_ids=["0"*64])
        for access, previews in [("metadata", "true"), ("preview", "true"), ("read", "false")]:
            self.env.update(MAIL_ACCESS=access, MAIL_ATTACHMENT_PREVIEWS=previews)
            self.assertNotIn("attachment_preview_batch", post("policy")[1])
            self.assertEqual(post("attachment_previews", **args)[0], 404)
        self.env.update(MAIL_ATTACHMENT_PREVIEWS="true", MAIL_MAX_CHARS="100", MAIL_EXCEPTIONS="true")
        self.assertEqual(post("policy")[1]["attachment_preview_batch"],
                         dict(max_files=5, max_chars=100, max_bytes=1048576))
        for bad in [None, False, "0"*64, [], ["*"], ["A"*64], ["0"*63], ["0"*65], ["0"*64]*2,
                    [str(i)*64 for i in range(6)], [0], [[]], [{}]]:
            self.assertEqual(post("attachment_previews", message_id="test", attachment_ids=bad)[0], 400)
        for changes in [dict(all=True), dict(member_id="0"*64), dict(original=True), dict(attachment_id="0"*64),
                        dict(message_id="../test"), *(dict(max_chars=n) for n in [None, False, 0, -1, 101, 2.0, "20"])]:
            self.assertEqual(post("attachment_previews", **{**args, **changes})[0], 400)
        self.assertFalse(provider.calls)
        self.assertRaises(UserError, Guard(provider, Policy(attachments=True)).attachment_previews, "test", [])
        self.assertRaises(NotFound, Guard(provider, Policy(originals=True)).attachment_previews, **args)
        self.assertEqual(post("attachment_previews", **args, max_chars=1),
                         (200, {"results": [dict(attachment_id="0"*64, status="not_found")]}))
        self.convert.assert_not_called()

    def test_five_selected_only_one_message_and_zip_listing(self):
        bundle = zipped({"docs/bill.csv": CSV, "other.csv": b"Item,Qty\nsibling,2"})
        guard = sample_guard(("bill.pdf", pdf("Tea 40")), ("bill.docx", word()), ("bill.xlsx", workbook()),
                             ("bill.csv", CSV), ("bundle.zip", bundle), ("bill.csv", b"Item,Qty\nunselected,3"))
        guard.provider.messages["test"].has_attachments = True
        row, = guard.search()["emails"]
        self.assertTrue(row["has_attachments"])
        self.assertNotIn("attachments", row)
        files = guard.read("test")["attachments"]
        ids = [f["attachment_id"] for f in reversed(files[:5])]
        self.assertTrue(all({"name", "size", "format", "status", "attachment_id"} <= f.keys() for f in files))
        self.convert.assert_not_called()
        guard.provider.calls.clear()
        rows = guard.attachment_previews("test", ids)["results"]
        self.assertEqual(guard.provider.calls, [("test", True)])
        self.assertEqual([row["attachment_id"] for row in rows], ids)
        self.assertEqual([row["format"] for row in rows], ["zip", "csv", "xlsx", "docx", "pdf"])
        self.assertEqual([row["status"] for row in rows], ["ok"]*5)
        self.assertEqual(self.convert.call_count, 5)
        self.assertTrue(all(c.args[2] == -1 and b"unselected" not in c.args[0] for c in self.convert.call_args_list))
        for value in ("sibling", "unselected", "content_base64", "user_code", "request_id"):
            self.assertNotIn(value, str(rows))
        inner = rows[0]["members"][0]["member_id"]
        result = guard.attachment_preview("test", ids[0], inner)
        self.assertEqual(result["sheets"], rows[1]["sheets"])
        self.assertNotIn("other.csv", str(result))
        self.assertEqual(self.convert.call_args.args, (bundle, "zip", 0))
        self.assertEqual(guard.attachment_previews("test", [inner])["results"][0]["status"], "not_found")

    def test_gateway_transfer_once_per_read_or_batch_and_changed_bytes(self):
        gmail = GmailBackend("https://gateway.example.org/mcp")
        guard = Guard(gmail, Policy(attachments=True))
        bodies = [CSV, b"Item,Qty\nPaper,3", b"Item,Qty\nWater,1"]
        message = dict(Id="test", Subject="Order", Body="Receipt", HasAttachments=True)

        def gateway(name, args):
            if name == "gmail_SearchEmails":
                self.assertNotIn("includeAttachments", args)
                return dict(Emails=[message])
            self.assertEqual((name, args), ("gmail_GetEmail", dict(id="test", includeAttachments=True)))
            return dict(message, Attachments=[dict(Name="bill.csv", ContentType="text/csv", Size=len(data),
                                                  ContentBytes=base64.b64encode(data).decode()) for data in bodies])

        with patch.object(gmail.client, "call", side_effect=gateway) as calls:
            summary, = guard.search()["emails"]
            self.assertTrue(summary["has_attachments"])
            self.assertNotIn("attachments", summary)
            ids = inventory(guard)
            self.assertEqual(calls.call_count, 2)
            self.convert.assert_not_called()
            rows = guard.attachment_previews("test", [ids[1], ids[0]])["results"]
            self.assertEqual(calls.call_count, 3)
            self.assertIn("Paper", str(rows[0]))
            self.assertNotIn("Water", str(rows))
            self.assertCountEqual([c.args[0] for c in self.convert.call_args_list], bodies[:2])
            bodies[0] = CSV.replace(b"40", b"41")
            rows = guard.attachment_previews("test", ids[:2])["results"]
            self.assertEqual(calls.call_count, 4)
            self.assertEqual([r["status"] for r in rows], ["not_found", "ok"])
            self.assertEqual(self.convert.call_count, 3)
            self.assertEqual(self.convert.call_args.args[0], bodies[1])

    def test_message_rechecked_including_unselected_filename(self):
        guard = sample_guard(("a.csv", CSV), ("b.csv", CSV))
        ids = inventory(guard)
        msg = guard.provider.messages["test"]
        for guard_policy, signal in [(Policy(attachments=True, labels=("Inbox",)), "b.csv"),
                                     (Policy(attachments=True), "verification code.pdf")]:
            msg.attachments[-1].name = signal
            rows = Guard(guard.provider, guard_policy).attachment_previews("test", ids)["results"]
            self.assertEqual([r["status"] for r in rows], ["withheld", "withheld"])
            self.assertNotIn("name", str(rows))
        msg.attachments.append(Attachment("restricted.csv", "text/csv", CSV))
        blocked = Guard(guard.provider, Policy(attachments=True, deny=("restricted",)))
        self.assertEqual(blocked.attachment_previews("test", ids[:1])["results"][0]["security_category"], "restricted")
        self.convert.assert_not_called()

    def test_redaction_across_files_and_late_signals_before_budgets(self):
        detector = Mock()
        detector.attack.side_effect = lambda text: "marker" in text
        data = f"Tracking,PIN,Card,RC\nT12941,738251,{PAN},{RC}".encode()
        long = b"Item,Qty\n" + b"Tea,3\n"*200
        guard = sample_guard(("repeat.csv", b"Item,Qty\nPaper,738251"), ("parcel.csv", data),
                             ("attack.csv", long+b"marker,9"), ("reset.csv", long+b"Password reset,9"),
                             detector=detector)
        rows = guard.attachment_previews("test", inventory(guard), 1200)["results"]
        self.assertEqual([r["status"] for r in rows], ["ok", "ok", "withheld", "withheld"])
        self.assertEqual([r["security_category"] for r in rows[2:]], ["document_attack", "password_reset"])
        self.assertIn("T12941", str(rows))
        for secret in ("738251", PAN, RC):
            self.assertNotIn(secret, str(rows) + str(detector.attack.call_args_list))
        self.assertNotIn("Tea", str(rows))
        detector.attack.side_effect = [False, False, TimeoutError("private")]
        with self.assertLogs(level="ERROR") as logs:
            row, = guard.attachment_previews("test", inventory(guard)[:1])["results"]
        self.assertEqual(row["security_category"], "detector_unavailable")
        self.assertNotIn("private", str(row) + str(logs.output))

    def test_individual_failures_never_return_raw_content_or_exception_text(self):
        guard = sample_guard(("empty.csv", b""), ("photo.png", b"private"), ("bad.zip", b"bad"),
                             ("failed.pdf", b"failed"), ("valid.pdf", b"valid"))

        def reply(data, kind, member):
            if data == b"bad":
                return dict(status="ok", members=[["private", False, "csv"]])
            if data == b"failed":
                raise TimeoutError("private")
            return dict(status="ok", blocks=[["page", "Delivered"]], content_base64="private")

        self.convert.side_effect = reply
        with self.assertLogs(level="ERROR") as logs:
            rows = guard.attachment_previews("test", inventory(guard))["results"]
        self.assertEqual([r["status"] for r in rows], ["empty", "unsupported", "unavailable", "unavailable", "ok"])
        self.assertEqual(self.convert.call_count, 3)
        self.assertNotIn("private", str(rows) + str(logs.output))
        self.assertIn("Delivered", rows[-1]["markdown"])

    def test_shared_tracking_and_collection_id_is_withheld_across_selections(self):
        guard = sample_guard(("guide.pdf", pdf("Your tracking number T234481 is also your pickup code.")),
                             ("invoice.pdf", pdf("Tracking ID T234481")), ("account.pdf", pdf("Reset your password")))
        rows = guard.attachment_previews("test", inventory(guard))["results"]
        self.assertEqual([r["security_category"] for r in rows],
                         ["pickup_credential", "pickup_credential", "password_reset"])
        self.assertNotIn("T234481", str(rows))

    def test_total_text_table_and_json_budgets(self):
        guard = sample_guard(("a.pdf", b"long"), ("b.pdf", b"short"))
        ids = inventory(guard)
        self.assertEqual([r["status"] for r in guard.attachment_previews("test", ids, 1)["results"]], ["limit"]*2)
        self.convert.assert_not_called()
        self.convert.side_effect = lambda data, *_: dict(status="ok", blocks=[
            ["page", "\U0001f4e6"*45000 if data == b"long" else "Item "*40]])
        results = guard.attachment_previews("test", ids, 101)["results"]
        self.assertEqual([len(r["markdown"]) for r in results], [50, 50])
        self.assertTrue(all(r["truncated"] for r in results))
        result = guard.attachment_previews("test", ids, 200000)
        self.assertEqual([r["status"] for r in result["results"]], ["limit", "ok"])
        self.assertLessEqual(len(json.dumps(result).encode()), 1048576)
        self.convert.side_effect = parsed
        guard = sample_guard(("a.csv", CSV*30), ("b.csv", CSV*30))
        rows = guard.attachment_previews("test", inventory(guard), 239)["results"]
        self.assertTrue(all(r["truncated"] for r in rows))
        self.assertTrue(all(len(json.dumps(r["sheets"], ensure_ascii=False)) <= 119 for r in rows))

    def test_process_wide_conversion_bound_includes_single_previews(self):
        guard = sample_guard(*[(f"{n}.csv", CSV) for n in range(5)])
        ids = inventory(guard)
        first_pair, release, lock = threading.Event(), threading.Event(), threading.Lock()
        active = peak = 0

        def run(*args):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                if active == 2:
                    first_pair.set()
            self.assertTrue(release.wait(5))
            with lock:
                active -= 1
            return parsed(*args)

        self.convert.side_effect = run
        with ThreadPoolExecutor(3) as pool:
            requests = [pool.submit(guard.attachment_previews, "test", ids) for _ in range(2)]
            requests.append(pool.submit(guard.attachment_preview, "test", ids[0]))
            try:
                self.assertTrue(first_pair.wait(5))
            finally:
                release.set()
            for request in requests:
                self.assertIn("ok", str(request.result()))
        self.assertEqual((peak, self.convert.call_count), (2, 11))
