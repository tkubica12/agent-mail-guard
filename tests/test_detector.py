import json
import secrets
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from waitress import create_server

from guard.detector import AzureShield, LocalShield, chunks, configured_detector
from guard.gmail import GmailBackend
from guard.model import Attachment, Message
from guard.service import Guard, Policy
from prompt_worker import application
from test_policy import Fake, PAN, RC


class DetectorTests(unittest.TestCase):
    def test_fields_and_masking_before_detector(self):
        detector = Mock()
        detector.attack.return_value = False
        msg = Message("a", "Test subject", "desk@example.org", "Desk Name", "to@example.org", "cc@example.org",
                      "date stamp", "thread key", "unsafe raw preview", "Body   text " + PAN + " RČ: " + RC,
                      labels=["label"], attachments=[Attachment("test.pdf", "application/pdf", b"ignored")])
        g = Guard(Fake(msg), Policy(attachments=True), detector)
        for result in [g.search(), g.read("a"), g.attachments("a")]:
            self.assertNotIn(PAN, str(result))
            self.assertNotIn(RC, str(result))
        for call in detector.attack.call_args_list:
            text = call.args[0]
            for field in ["Test subject", "desk@example.org", "Desk Name", "to@example.org", "cc@example.org",
                          "date stamp", "thread key", "Body text", "Body   text", "label", "test.pdf", "application/pdf"]:
                self.assertIn(field, text)
            for part in [PAN, RC, "ignored", "unsafe raw preview"]:
                self.assertNotIn(part, text)
        msg.subject = "Password reset"
        g.search()
        self.assertEqual(detector.attack.call_count, 3)

    def test_chunk_boundary_and_fail_closed(self):
        text = "A" * 4700 + " pattern " + "B" * 4900
        parts = list(chunks(text))
        self.assertTrue(all(len(p) <= 4800 for p in parts))
        self.assertEqual(parts[0][-256:], parts[1][:256])
        self.assertEqual(parts[0] + "".join(p[256:] for p in parts[1:]), text)
        msg = Message("a", "Private", text="x" * 9800 + " pattern ", attachments=[Attachment("x", "text/plain", b"bytes")])
        detector = Mock()
        detector.attack.side_effect = lambda part: "pattern" in part
        g = Guard(Fake(msg), Policy(attachments=True), detector)
        self.assertIsNone(g.search()["emails"][0]["snippet"])
        self.assertEqual(g.read("a", 500)["security_category"], "document_attack")
        self.assertEqual(g.attachments("a")["attachments"], [])
        for response in [None, "false", TimeoutError("private")]:
            detector.attack.side_effect = [response]
            with self.assertLogs(level="ERROR") as logs:
                result = g.read("a")
            self.assertEqual(result["security_category"], "detector_unavailable")
            self.assertNotIn("private", str(logs.output))
            self.assertNotIn("Private", str(result))

    def test_azure_documents_wire(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(configured_detector())
        self.assertRaises(ValueError, AzureShield, "https://example.org")
        client = AzureShield("https://example.cognitiveservices.azure.com")
        with patch("guard.detector.managed_identity_token", return_value="synthetic") as token, \
                patch("guard.detector.open_request") as send, patch("guard.detector.json.load") as load:
            send.return_value.__enter__.return_value.status = 200
            load.return_value = {"documentsAnalysis": [{"attackDetected": True}]}
            self.assertTrue(client.attack("document only"))
            req = send.call_args.args[0]
            token.assert_called_with("https://cognitiveservices.azure.com")
            self.assertEqual(req.get_header("Authorization"), "Bearer synthetic")
            self.assertTrue(req.full_url.endswith("/contentsafety/text:shieldPrompt?api-version=2024-09-01"))
            data = json.loads(req.data)
            self.assertEqual(data["documents"], ["document only"])
            self.assertNotIn("document only", data["userPrompt"])
            load.return_value = {"documentsAnalysis": []}
            self.assertRaises(ValueError, client.attack, "text")

    def test_local_worker_boundary(self):
        token = secrets.token_urlsafe()
        server = create_server(application(token.encode(), lambda s: "notice" in s), host="127.0.0.1", port=0)
        worker = threading.Thread(target=server.run, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "token"
                path.write_text(token)
                detector = LocalShield(server.effective_port, str(path))
                self.assertFalse(detector.attack("Hello"))
                self.assertTrue(detector.attack("notice"))
                path.write_text(secrets.token_urlsafe())
                with self.assertLogs(level="ERROR"):
                    result = Guard(Fake(Message("a", text="content")), detector=detector).read("a")
                self.assertEqual(result["security_category"], "detector_unavailable")
        finally:
            server.task_dispatcher.shutdown()
            server.close()
            worker.join(5)
        self.assertFalse(worker.is_alive())

    def test_restrictions_apply_even_with_id(self):
        now = datetime.now(timezone.utc)
        msg = Message("m", sender="Desk <desk@example.org>", labels=["INBOX", "Other"], date=now.isoformat(),
                      text="Details " * 100, attachments=[Attachment("a", "text/plain", b"a")])
        for policy in [Policy(labels=("Archive",), attachments=True), Policy(senders=("other@example.org",), attachments=True),
                       Policy(max_age_days=2, attachments=True)]:
            msg.date = (now - timedelta(days=3)).isoformat()
            g = Guard(Fake(msg), policy)
            self.assertEqual(g.search()["emails"], [])
            self.assertIsNone(g.read("m")["body"])
            self.assertEqual(g.attachments("m")["attachments"], [])

    def test_untrimmed_text_assessed_before_release(self):
        detector = Mock()
        detector.attack.side_effect = lambda text: "marker" in text
        g = Guard(Fake(Message("m", text="Hello\n> marker " + PAN)), Policy(strip_quotes=True), detector)
        self.assertEqual(g.read("m")["security_category"], "document_attack")
        self.assertNotIn(PAN, detector.attack.call_args.args[0])

    def test_metadata_and_preview(self):
        msg = Message("m", sender="Desk <desk@example.org>", labels=["INBOX", "Other"], text="Details " * 100)
        for level in ("metadata", "preview"):
            g = Guard(Fake(msg), Policy(access=level, attachments=True, senders=("desk@example.org",), labels=("INBOX",)))
            self.assertIsNone(g.read("m")["body"])
            self.assertEqual(g.read("m")["labels"], ["INBOX"])
            self.assertEqual(g.read("m")["snippet"] is None, level == "metadata")
            self.assertEqual(g.attachments("m")["attachments"], [])

    def test_link_uses_fixed_origin(self):
        backend = GmailBackend("https://example.org")
        msg = Message("abcd0123456789")
        with patch.object(backend, "get", return_value=msg):
            g = Guard(backend, Policy(original_links=True))
            self.assertEqual(g.read(msg.id)["original_url"], "https://mail.google.com/mail/u/0/#all/abcd0123456789")
            msg.thread_id = "https://example.org"
            self.assertIsNone(g.read(msg.id)["original_url"])
            msg.subject = "Password reset"
            self.assertNotIn("original_url", g.read(msg.id))
