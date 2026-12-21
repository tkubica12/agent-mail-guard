import base64
import imaplib
import io
import json
import unittest
from contextlib import nullcontext
from email.message import EmailMessage
from unittest.mock import patch

from guard import azure
from guard.gmail import GmailBackend, GatewayClient, _response
from guard.imap import BODY, INFO, ImapBackend, ReadOnlyIMAP, _decode_id, _encode_id, _matches
from guard.model import NotFound, UserError
from guard.query import parse_query, render
from guard.service import Guard, Policy


def sample():
    mail = EmailMessage()
    mail["From"] = "Example Library <desk@example.org>"
    mail["Subject"] = "Půjčené knihy"
    mail["To"] = "test@example.org"
    mail.set_content("Termín vrácení: 1. 2. 2031")
    mail.add_alternative("<p>Termín <b>vrácení</b></p>", subtype="html")
    mail.add_attachment(b"pdf", maintype="application", subtype="pdf", filename="notice.pdf")
    inner = EmailMessage()
    inner.set_content("untrusted attachment")
    mail.add_attachment(inner)
    return mail


class Mailbox:
    def __init__(self, raw):
        self.raw = raw
        self.calls = []
        self.validity = 3
        self.size = len(raw)

    def list(self, *args):
        return "OK", [b'(\\Trash) "/" "Trash"', b'() "/" "INBOX"', b'(\\Noselect) "/" "Archive"']

    def select(self, folder, readonly=False):
        assert readonly and folder == '"INBOX"'
        return "OK", [b"2"]

    def response(self, name):
        assert name == "UIDVALIDITY"
        return name, [str(self.validity).encode()]

    def uid(self, name, *args):
        self.calls.append((name, *args))
        if name == "SEARCH":
            return "OK", [b"5 7"]
        assert name == "FETCH"
        result = []
        for uid in args[0].split(","):
            if args[1] == INFO:
                line = f'1 (UID {uid} RFC822.SIZE {self.size} FLAGS () INTERNALDATE "01-Feb-2031 01:00:00 +0100")'
                result.append(line.encode())
            else:
                assert args[1] == BODY
                result.extend([(b"1 (BODY[] {123}", self.raw), f" UID {uid})".encode()])
        return "OK", result


class ParcelDelivery(unittest.TestCase):
    def test_instructions_are_not_credentials(self):
        for text, hint in [
            ("PIN vám přijde v SMS. Číslo zásilky 72359173.", "SMS"),
            ("PIN je ve zprávě SMS. Balík 42921.", "SMS"),
            ("Kód pro vyzvednutí obdržíte v SMS.", "SMS"),
            ("PIN najdete v aplikaci.", "app"),
            ("Kód k vyzvednutí naleznete v mobilní aplikaci.", "app"),
            ("Z-BOX otevřete jen pomocí aplikace.", "app"),
            ("Vyzvedávací kód bude k dispozici později.", "Follow the carrier"),
            ("Your pickup PIN will be sent by SMS. Tracking 8391334.", "SMS"),
            ("Open the locker with the carrier app.", "app"),
            ("PIN is in the app. Tracking code ZZ8921.", "app"),
        ]:
            mail = EmailMessage()
            mail["Subject"] = "Delivery"
            mail.set_content(text)
            imap, gmail = ImapBackend(), GmailBackend("https://example.org")
            with patch.object(imap, "_connect", return_value=nullcontext(Mailbox(mail.as_bytes()))), \
                    patch.object(gmail.client, "call", return_value=dict(Id="abc", Subject="Delivery", Body=text)):
                for provider, key in ((imap, _encode_id("INBOX", 3, 7)), (gmail, "abc")):
                    with self.subTest(text=text, provider=type(provider).__name__):
                        result = Guard(provider).read(key)
                        self.assertEqual(result["body"], text)
                        self.assertIn(hint, result["pickup_note"])
                        self.assertNotIn("original delivery notice", result["pickup_note"])

    def test_tracking_not_collection_across_providers(self):
        for subject, body, secret, public in [
            ("Zásilka X706021", "Z-BOX Příčná 4, do 2. 5. PIN: 305821, objednávka 735281", "305821",
             ["X706021", "Příčná 4", "2. 5.", "735281"]),
            ("Parcel 837261", "Tracking code: TR400783 | Pickup code: AB73C | locker 25", "AB73C",
             ["837261", "TR400783", "locker 25"]),
            ("Zásilka 500201 připravena", "Heslo pro vyzvednutí: 500201. Brno, 10:00", "500201", ["Brno", "10:00"]),
            ("Zásilka připravena", "<table><tr><th>Objednávka</th><th>PIN</th><th>Adresa</th></tr>"
             "<tr><td>9473016</td><td>953017</td><td>Příčná 11</td></tr></table>", "953017", ["9473016", "Příčná 11"]),
            ("Delivery", "Shipment 923205 ready. Open locker: https://example.org/unlock/737551", "737551", ["923205"]),
            ("Parcel", "Tracking 836723. QR code: 300872. Repeat 300872", "300872", ["836723"]),
            ("Zásilka", '<table role="presentation"><tr><td>Tracking</td><td><b>PIN:</b></td><td>Místo</td></tr>'
             "<tr><td>TR018231</td><td>454447</td><td>Brno</td></tr></table>", "454447", ["TR018231", "Brno"]),
            ("Parcel", "Use 62487 to open your locker. Tracking: TR55021", "62487", ["TR55021"]),
            ("Heslo pro vyzvednutí: 653872", "Balík 7713312, do 10:00", "653872", ["7713312", "10:00"]),
            ("Z-box", "PIN pro otevření Z-BOXu je 4670. Zásilka Z8352581", "4670", ["Z8352581"]),
            ("Parcel", "Pickup PIN: 391278! Repeat 391278. Tracking T73728.", "391278", ["T73728"]),
            ("Parcel", "Open the locker with code A123B. Tracking T80541.", "A123B", ["T80541"]),
            ("Zásilka", "Přístup do boxu: https://example.org/a/293118. Zásilka 82557.", "293118", ["82557"]),
            ("Zásilka", "Zásilka 834917. PIN je v SMS: 738122.", "738122", ["834917"]),
            ("Zásilka 73467", "Heslo pro vyzvednutí vaší zásilky je 498127.", "498127", ["73467"]),
            ("Zásilka 73467", "Pro otevření boxu zadejte 498127.", "498127", ["73467"]),
            ("Zásilka 73467", "QR kód pro vyzvednutí: 498127.", "498127", ["73467"]),
            ("Zásilka 73467", "Vyzvedávací kód (PIN): 498127.", "498127", ["73467"]),
            ("Parcel 73467", "Your collection code for this parcel is 498127.", "498127", ["73467"]),
        ]:
            mail = EmailMessage()
            mail["Subject"] = subject
            mail.set_content(body, subtype="html")
            mail.add_attachment(b"file", maintype="application", subtype="pdf", filename=secret + ".pdf")
            imap, gmail = ImapBackend(), GmailBackend("https://example.org")
            data = dict(Id="abcd1234567890", Subject=subject, Body=body, LabelIds=[secret],
                        Attachments=[dict(Name=secret + ".pdf", ContentType="application/pdf", ContentBytes="ZmlsZQ==")])
            with patch.object(imap, "_connect", return_value=nullcontext(Mailbox(mail.as_bytes()))), \
                    patch.object(gmail.client, "call", side_effect=lambda op, args: (
                        dict(Emails=[data]) if op == "gmail_SearchEmails" else data)):
                for provider in (imap, gmail):
                    with self.subTest(body=body, provider=type(provider).__name__):
                        guard = Guard(provider, Policy(attachments=True, original_links=True))
                        row = guard.search(max_results=1)["emails"][0]
                        message = guard.read(row["id"])
                        self.assertIn("pickup_note", row)
                        self.assertNotIn("original_url", message)
                        self.assertNotIn(secret, str([row, message, guard.attachments(row["id"])]))
                        for value in public:
                            self.assertIn(value, message["subject"] + message["body"])

    def test_no_parcel_exception_for_authentication_or_denied_text(self):
        for extra in ("OTP: 321987", "Reset your password", "Your verification code is 345189",
                      "Přihlášení do aplikace", "Account recovery", "Restricted phrase",
                      "PIN najdete v SMS. OTP: 246866",
                      "Přihlašovací PIN: 938421", "Pickup code is the tracking number.",
                      "Použijte číslo zásilky jako PIN.", "Use the tracking number as your pickup code."):
            mail = EmailMessage()
            mail.set_content("Zásilka 83012. PIN: 551304. " + extra)
            imap = ImapBackend()
            with patch.object(imap, "_connect", return_value=nullcontext(Mailbox(mail.as_bytes()))):
                guard = Guard(imap, Policy(deny=("restricted phrase",)))
                self.assertEqual(guard.search()["withheld"], 2)


class IMAP(unittest.TestCase):
    def test_command_allowlist(self):
        client = object.__new__(ReadOnlyIMAP)
        forbidden = [("SELECT", "INBOX"), ("AUTHENTICATE", "EXTERNAL"), ("FETCH", "1", "(BODY[])"),
                     ("UID", "FETCH", "1", "(RFC822)"), ("UID", "FETCH", "1", "(BODY[TEXT])"),
                     ("UID", "SEARCH", "foo\r\nbar"), ("EXAMINE", "x\nx"), ("UID", "FETCH", "1:*", BODY)]
        for verb in ("COPY", "STORE", "MOVE", "DELETE", "APPEND", "EXPUNGE", "CLOSE", "CREATE", "RENAME"):
            forbidden.extend([(verb, "1"), ("UID", verb, "1")])
        for args in forbidden:
            with self.subTest(args=args), self.assertRaises(imaplib.IMAP4.error):
                client._command(*args)
        with patch.object(imaplib.IMAP4_SSL, "_command") as call:
            client._command("UID", "FETCH", "5,7", BODY)
            call.assert_called_once_with("UID", "FETCH", "5,7", BODY)

    def test_translation(self):
        query = parse_query('from:example.org subject:(bill OR účet) after:2031/02/03 -is:read in:inbox has:attachment "půjčená kniha"')
        self.assertEqual(list(map(render, query.keys)), ['FROM "example.org"', None, "SINCE 03-Feb-2031", "NOT (SEEN)", None])
        self.assertEqual(query.folders, ["inbox"])
        self.assertTrue(query.has_attachment)
        self.assertEqual(render(parse_query("blue OR green").keys[0]), 'OR (TEXT "blue") (TEXT "green")')
        self.assertEqual(render(parse_query("larger:5K").keys[0]), "LARGER 5120")
        self.assertTrue(render(parse_query("newer_than:1d").keys[0]).startswith("SINCE "))
        for text in ["unknown:term", "after:2031/02/29", "OR", "one OR", "subject:hello\nworld", "newer_than:99999y", "x " * 65]:
            with self.subTest(text=text), self.assertRaises(UserError):
                parse_query(text)

    def test_encoded_header_or_negation(self):
        lookup = {"ALL": b"1 2 3 4", 'FROM "example.org"': b"1 2 3", ("SUBJECT", "účet"): b"",
                  ("TEXT", "účet"): b"2 3", 'SUBJECT "bill"': b"1", ("TEXT", "zrušeno"): b"1"}

        class Encoded:
            literal = None

            def uid(self, command, *args):
                if command == "FETCH":
                    assert args == ("2,3", "(UID BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
                    return "OK", [(b"1 (UID 2", b"Subject: =?utf-8?q?=C3=BA=C4=8Det?=\r\n\r\n"), b")",
                                  (b"2 (UID 3", b"Subject: News\r\n\r\n"), b")"]
                assert command == "SEARCH"
                key = args[0]
                if self.literal:
                    assert args[:2] == ("CHARSET", "UTF-8")
                    key, self.literal = (args[2], self.literal.decode()), None
                return "OK", [lookup[key]]

        query = parse_query("from:example.org subject:(bill OR účet) -zrušeno")
        self.assertEqual(_matches(Encoded(), query), {2})

    def test_end_to_end(self):
        mailbox = Mailbox(sample().as_bytes())
        backend = ImapBackend()
        service = Guard(backend, Policy(attachments=True))
        with patch.object(backend, "_connect", return_value=nullcontext(mailbox)):
            page = service.search("in:inbox has:attachment", 1)
            self.assertEqual(page["next_page_token"], "1")
            msg = page["emails"][0]
            self.assertEqual(_decode_id(msg["id"]), ("INBOX", 3, 7))
            self.assertEqual(msg["sender_name"], "Example Library")
            self.assertEqual(msg["subject"], "Půjčené knihy")
            self.assertTrue(msg["unread"])
            self.assertEqual(msg["date"], "2031-02-01T00:00:00+00:00")
            self.assertNotIn("body", msg)
            self.assertIn("Termín vrácení", service.read(msg["id"])["body"])
            self.assertEqual(service.search("", 1, "1")["emails"][0]["id"], _encode_id("INBOX", 3, 5))
            files = service.attachments(msg["id"])
            self.assertEqual(files["attachments"][0]["name"], "notice.pdf")
            self.assertEqual(files["attachments"][1]["status"], "unsupported")
            mailbox.size += 1
            self.assertTrue(service.read(msg["id"])["security_withheld"])
            mailbox.size = 41 * 1024**2
            self.assertEqual(service.attachments(msg["id"])["attachments"], [])
            self.assertEqual(mailbox.calls[-1][-1], INFO)
            mailbox.validity += 1
            self.assertRaises(NotFound, service.read, msg["id"])
            self.assertRaises(UserError, service.read, _encode_id("invalid\r\n", 3, 7))

    def test_alternative_and_late_signals(self):
        for alt in ["<div>Verify your account</div>", '<a href="https://example.org/reset/x">Link</a>',
                    "<p>" + "news " * 9000 + "Account recovery</p>"]:
            msg = EmailMessage()
            msg.set_content("Innocent preview")
            msg.add_alternative(alt, subtype="html")
            backend = ImapBackend()
            with patch.object(backend, "_connect", return_value=nullcontext(Mailbox(msg.as_bytes()))):
                self.assertEqual(Guard(backend).search()["withheld"], 2)

    def test_tls_and_vault(self):
        env = {"IMAP_HOST": "imap.seznam.cz", "KEY_VAULT_URI": "https://example.vault.azure.net/"}
        with patch.dict("os.environ", env, clear=True), patch("guard.imap.ReadOnlyIMAP") as client, \
                patch("guard.imap.key_vault_secret", side_effect=["user@example.org", "dummy"]) as lookup:
            with ImapBackend()._connect():
                pass
            self.assertEqual(client.call_args.args, ("imap.seznam.cz", 993))
            self.assertTrue(client.call_args.kwargs["ssl_context"].check_hostname)
            self.assertEqual(lookup.call_count, 2)
            client.return_value.__enter__.return_value.login.assert_called_once_with('"user@example.org"', "dummy")


class Response(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data if isinstance(data, bytes) else json.dumps(data).encode())
        self.headers = headers or {}


class Gateway(unittest.TestCase):
    url = "https://gateway.example.org/mcp"

    def test_stream_and_json(self):
        events = b': ping\n\ndata: {"method":"progress"}\n\ndata: {"id":2,\ndata: "result":{}}\n\n'
        self.assertEqual(_response(Response(events, {"Content-Type": "text/event-stream"}), 2)["result"], {})
        self.assertRaises(RuntimeError, _response, Response(events, {"Content-Type": "text/event-stream"}), 3)

    def test_handshake_paging_redaction_and_attachments(self):
        calls = []
        data = dict(Id="abc1", Subject="Books", Snippet="untrusted preview", LabelIds=["INBOX"],
                    Body="<p>Visit <a href='https://example.org/p?sig=hidden'>catalog</a></p>",
                    HasAttachments=True, IsRead=False)

        def send(req, timeout):
            payload = json.loads(req.data)
            calls.append(payload)
            self.assertEqual(req.get_method(), "POST")
            self.assertEqual(req.get_header("Authorization"), "Bearer synthetic")
            if payload["method"] == "initialize":
                return Response(dict(id=payload["id"], result={}), {"Mcp-Session-Id": "example"})
            self.assertEqual(req.get_header("Mcp-session-id"), "example")
            if payload["method"] == "notifications/initialized":
                return Response(b"")
            params = payload["params"]
            args = params["arguments"]
            if params["name"] == "gmail_SearchEmails":
                self.assertLessEqual(args["maxResults"], 25)
                if "pageToken" not in args:
                    output = dict(Emails=[data], NextPageToken="more")
                else:
                    self.assertEqual(args["pageToken"], "more")
                    output = dict(Emails=[dict(data, Id="abc2", Body="Verification code: 905544")])
            else:
                self.assertEqual(params["name"], "gmail_GetEmail")
                output = dict(data)
                if args.get("includeAttachments"):
                    output["Attachments"] = [dict(Name="a.pdf", ContentType="application/pdf",
                                                  ContentBytes=base64.b64encode(b"file").decode()),
                                             dict(Name="forward.eml", ContentType="message/rfc822")]
            return Response(dict(id=payload["id"], result=dict(content=[dict(text=json.dumps(output))])))

        with patch("guard.gmail.open_request", side_effect=send), \
                patch("guard.gmail.managed_identity_token", return_value="synthetic"):
            guard = Guard(GmailBackend(self.url), Policy(attachments=True))
            page = guard.search("from:example.org", 50)
            self.assertEqual((page["count"], page["withheld"]), (2, 1))
            self.assertNotIn("905544", str(page))
            self.assertEqual(page["emails"][0]["snippet"], "Visit catalog")
            self.assertEqual(guard.read("abc1")["body"], "Visit catalog")
            files = guard.attachments("abc1")
            self.assertEqual(files["attachments"][0]["size"], 4)
            self.assertEqual(files["attachments"][1]["status"], "unsupported")
            self.assertEqual(len(calls), 6)
            self.assertRaises(ValueError, guard.provider.client.call, "unknown", {})

    def test_partial_and_missing_body(self):
        backend = GmailBackend(self.url)
        row = dict(Id="a1", Subject="Hello", Snippet="partial")
        with patch.object(backend.client, "call", side_effect=[dict(Emails=[row]), dict(row, Body="Password reset")]):
            self.assertEqual(Guard(backend).search()["withheld"], 1)
        with patch.object(backend.client, "call", return_value=dict(row, Body="sample", IsTruncated=True)):
            self.assertTrue(Guard(backend).read("a1")["security_withheld"])

    def test_errors_and_retry(self):
        self.assertRaises(ValueError, GatewayClient, "http://example.org/mcp")
        client = GatewayClient(self.url)
        with patch.object(client, "_post", side_effect=[{}, None, dict(isError=True, content=[dict(text="Too many requests")]),
                                                       dict(content=[dict(text='{"error":"not found"}')])]), \
                patch("guard.gmail.time.sleep") as sleep:
            self.assertRaises(NotFound, client.call, "gmail_GetEmail", {})
            sleep.assert_called_once_with(2)

    def test_identity_and_secret_lookup(self):
        env = {"IDENTITY_ENDPOINT": "http://127.0.0.1/identity", "IDENTITY_HEADER": "test-only"}
        responses = [Response(dict(access_token="fake", expires_on=4102444800)), Response(dict(value="sample"))]
        with patch.dict("os.environ", env, clear=True), patch.dict(azure._tokens, clear=True), \
                patch.object(azure, "open_request", side_effect=responses) as send:
            self.assertEqual(azure.key_vault_secret("https://example.vault.azure.net", "imap-user"), "sample")
            self.assertIn("resource=https%3A%2F%2Fvault.azure.net", send.call_args_list[0].args[0].full_url)
            self.assertEqual(send.call_args_list[1].args[0].get_header("Authorization"), "Bearer fake")
            self.assertRaises(ValueError, azure.key_vault_secret, "http://example.org", "imap-user")
