import hashlib
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from waitress import create_server

from deploy import fetch_horizon, kit
from deploy.package import build
from guard import horizon, native_reader
from guard.detector import LocalShield, chunks, configured_detector
from guard.gmail import GmailBackend
from guard.http import dispatch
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

    def test_detector_modes(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(configured_detector())
        with patch.dict("os.environ", MAIL_DETECTOR="local", MAIL_PROMPT_TOKEN_FILE="worker-token"):
            self.assertIsInstance(configured_detector(), LocalShield)
        with patch.dict("os.environ", MAIL_DETECTOR="embedded"):
            self.assertIs(configured_detector(), horizon.embedded)
        for mode in ["azure", "", "unknown"]:
            with self.subTest(mode=mode), patch.dict("os.environ", {"MAIL_BACKEND": "gmail", "MAIL_DETECTOR": mode},
                                                    clear=True), patch("guard.gmail.GmailBackend") as backend:
                with self.assertLogs(level="ERROR"):
                    status, result = dispatch("search", b"{}")
                self.assertEqual(status, 502)
                self.assertNotIn("emails", result)
                backend.return_value.search.assert_not_called()

    def test_linux_packages_are_readable_by_a_different_worker_user(self):
        def install(command, check):
            target = Path(command[command.index("--target") + 1])
            target.mkdir(parents=True)
            (target / "dependency.py").write_bytes(b"dependency")
            (target / ".lock").touch()
            (target / "bin").mkdir()
            (target / "bin" / "tool.exe").write_bytes(b"build host path")

        with tempfile.TemporaryDirectory() as temp, patch("deploy.package.subprocess.run", install), \
                patch.object(horizon, "verified", return_value=b"fixture"):
            root = Path(temp)
            for options in ({}, {"horizon": root}):
                with self.subTest(options=options):
                    build(root / "app.zip", "unused", **options)
                    with zipfile.ZipFile(root / "app.zip") as archive:
                        self.assertEqual(archive.read(".python_packages/lib/site-packages/dependency.py"), b"dependency")
                        self.assertNotIn(".python_packages/lib/site-packages/bin/tool.exe", archive.namelist())
                        self.assertNotIn(".python_packages/lib/site-packages/.lock", archive.namelist())
                        self.assertIn("guard/__init__.py", archive.namelist())
                        for name, data in kit.verified().items():
                            self.assertEqual(archive.read(name), data)
                        self.assertNotIn("guard/native_reader.py", archive.namelist())
                        self.assertFalse(any(name.startswith("converter/") for name in archive.namelist()))
                        if "horizon" in options:
                            for name in horizon.ASSETS:
                                self.assertEqual(archive.read(f"{horizon.MODEL_DIR}/{name}"), b"fixture")
                        for entry in archive.infolist():
                            self.assertEqual(entry.create_system, 3, entry.filename)
                            self.assertEqual(entry.external_attr >> 16, 0o100644, entry.filename)
                            self.assertEqual(entry.compress_type, zipfile.ZIP_DEFLATED, entry.filename)

    def test_native_build_checks_filter_and_separates_verified_dependencies(self):
        def install(command, check):
            target = Path(command[command.index("--target") + 1])
            target.mkdir(parents=True)
            if target.name != "site-packages":
                self.assertIn("--require-hashes", command)
                self.assertEqual(Path(command[-1]).name, "reader.lock")
                (target / "reader_only.py").write_bytes(b"fixture")

        with tempfile.TemporaryDirectory() as temp, patch("deploy.package.subprocess.run", side_effect=install) as run:
            root = Path(temp)
            policy, output = root / "filter", root / "guard.zip"
            policy.write_bytes(b"test only")
            with self.assertRaises(ValueError):
                build(output, "unused", native_reader=policy)
            run.assert_not_called()
            with patch.object(native_reader, "FILTER_SHA256", hashlib.sha256(policy.read_bytes()).hexdigest()), \
                    patch.object(horizon, "verified", return_value=b"fixture"):
                build(output, "unused", horizon=root, native_reader=policy)
            with zipfile.ZipFile(output) as archive:
                names = archive.namelist()
                self.assertIn("approval_kit/LICENSE", names)
                self.assertIn("converter/packages/reader_only.py", names)
                self.assertNotIn(".python_packages/lib/site-packages/reader_only.py", names)
                self.assertNotIn("converter/serve.py", names)
                stamp = native_reader.fingerprint((n, archive.read(n)) for n in names
                                                  if n.startswith("converter/") or n == "guard/native_reader.py")
                self.assertIn(stamp.encode(), archive.read("guard/__init__.py"))
                self.assertIn(b"embedded", archive.read("guard/__init__.py"))

    def test_modified_approval_sdk_is_not_packaged(self):
        sources = kit.verified()
        with tempfile.TemporaryDirectory() as temp, patch.object(kit, "ROOT", Path(temp)):
            (Path(temp) / "approval_kit").mkdir()
            for name, data in sources.items():
                (Path(temp) / name).write_bytes(data)
            (Path(temp) / "approval_kit" / "client.py").write_bytes(b"changed")
            with patch("deploy.package.subprocess.run") as install, self.assertRaises(ValueError):
                build(Path(temp) / "app.zip", "unused")
            install.assert_not_called()

    def test_private_package_default_survives_missing_assets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / "guard.zip"
            with patch("deploy.package.subprocess.run"), patch.object(horizon, "verified", return_value=b"fixture"):
                build(package, "unused", horizon=root)
            with zipfile.ZipFile(package) as archive:
                for name in archive.namelist():
                    if name.startswith("guard/"):
                        archive.extract(name, root)
            # Isolate imports from both the checkout and any installed ML runtime.
            subprocess.run([sys.executable, "-IS", "-c", """
import os, sys
from unittest.mock import Mock
sys.path.insert(0, '.')
os.environ.pop('MAIL_DETECTOR', None)
from guard.detector import configured_detector
from guard.model import Message
from guard.service import Guard
guard = Guard(Mock(), detector=configured_detector())
result = guard.read_result(Message('m', text='private body'), 500)
assert result['security_category'] == 'detector_unavailable' and result['body'] is None
os.environ['MAIL_DETECTOR'] = 'off'
assert configured_detector() is None
"""], cwd=root, check=True, capture_output=True)

    def test_embedded_initializes_once_across_requests(self):
        with patch.object(horizon, "embedded", horizon.EmbeddedShield()), \
                patch.dict("os.environ", MAIL_DETECTOR="embedded"), \
                patch.object(horizon, "load_classifier", return_value=lambda text: "notice" in text) as load:
            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(lambda text: configured_detector().attack(text), ["notice", "hello"] * 10))
            self.assertEqual(outcomes, [True, False] * 10)
            load.assert_called_once()

    def test_embedded_invalid_model_and_load_failure_withhold_all_outputs(self):
        model = "onnx/model_quantized.onnx"
        fixture = b"valid"
        assets = {name: (len(fixture), hashlib.sha256(fixture).hexdigest()) for name in ("tokenizer.json", model)}
        runtime = Mock()
        runtime.InferenceSession.side_effect = RuntimeError("private failure")
        msg = Message("a", "Private", text="Private", attachments=[Attachment("Private", "text/plain", b"bytes")])
        with tempfile.TemporaryDirectory() as temp, patch.object(horizon, "MODEL_DIR", Path(temp)), \
                patch.object(horizon, "ASSETS", assets), \
                patch.dict(sys.modules, {"numpy": Mock(), "tokenizers": Mock(), "onnxruntime": runtime}):
            (Path(temp) / "tokenizer.json").write_bytes(fixture)
            path = Path(temp) / model
            path.parent.mkdir()
            for case, data in [("missing", None), ("truncated", b"bad"), ("hash", b"wrong"), ("load", fixture)]:
                with self.subTest(case=case), self.assertLogs(level="ERROR") as logs:
                    if data is not None:
                        path.write_bytes(data)
                    guard = Guard(Fake(msg), Policy(attachments=True), horizon.EmbeddedShield())
                    row = guard.search()["emails"][0]
                    self.assertEqual(row["security_category"], "detector_unavailable")
                    self.assertIsNone(row["snippet"])
                    self.assertNotIn("Private", str(row))
                    self.assertIsNone(guard.read("a")["body"])
                    self.assertEqual(guard.attachments("a")["attachments"], [])
                    self.assertNotIn("private failure", str(logs.output))
                    self.assertEqual(runtime.InferenceSession.call_count, int(case == "load"))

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

    def test_fetch_horizon_verifies_size_sha256_and_writes_apache_attribution(self):
        tok_bytes = b'{"version":"1.0"}'
        onnx_bytes = b"ONNX-MOCK-WEIGHTS"
        assets = {
            "tokenizer.json": (len(tok_bytes), hashlib.sha256(tok_bytes).hexdigest()),
            "onnx/model_quantized.onnx": (len(onnx_bytes), hashlib.sha256(onnx_bytes).hexdigest()),
        }
        payloads = {"/tokenizer.json": tok_bytes, "/onnx/model_quantized.onnx": onnx_bytes}

        def app(environ, start_response):
            data = payloads.get(environ["PATH_INFO"])
            if data is None:
                start_response("404 Not Found", [])
                return []
            start_response("200 OK", [("Content-Length", str(len(data)))])
            return [data]

        server = create_server(app, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.effective_port}"
            with tempfile.TemporaryDirectory() as tmp, patch.object(horizon, "ASSETS", assets):
                out = Path(tmp) / "horizon"
                fetch_horizon.download_verified(url, out)
                self.assertEqual((out / "tokenizer.json").read_bytes(), tok_bytes)
                self.assertEqual((out / "onnx/model_quantized.onnx").read_bytes(), onnx_bytes)
                self.assertIn("Apache License", (out / "LICENSE").read_text(encoding="utf-8"))
                self.assertIn(fetch_horizon.COMMIT, (out / "NOTICE").read_text(encoding="utf-8"))

                # Tampered file fails closed.
                payloads["/onnx/model_quantized.onnx"] = b"X" * len(onnx_bytes)
                with self.assertRaises(ValueError):
                    fetch_horizon.download_verified(url, Path(tmp) / "bad-hash")

                # Oversized file fails closed.
                payloads["/onnx/model_quantized.onnx"] = onnx_bytes + b"extra"
                with self.assertRaises(ValueError):
                    fetch_horizon.download_verified(url, Path(tmp) / "bad-size")
        finally:
            server.task_dispatcher.shutdown()
            server.close()
            thread.join(5)
        self.assertFalse(thread.is_alive())
