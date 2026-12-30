import base64
import imaplib
import io
import json
import re
import unittest
from contextlib import nullcontext
from email.message import EmailMessage
from email.policy import SMTP
from unittest.mock import patch
from urllib.error import HTTPError

from guard import azure
from guard.gmail import GmailBackend, GatewayClient, _response
from guard.imap import BODY, INFO, ImapBackend, ReadOnlyIMAP, _decode_id, _encode_id, _matches
from guard.model import NotFound, RateLimited, UserError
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


class SectionMailbox(Mailbox):
    capabilities = ("IMAP4REV1", "OBJECTID", "BINARY")

    def __init__(self, alternative="Regular order", last_name="third.csv"):
        self.identity = "object-A"
        self.transfers = []
        self.files = [b"Item,Qty\nTea,1", b"Item,Qty\nPaper,2", b"Item,Qty\nWater,3"]
        mail = EmailMessage(policy=SMTP)
        mail["Subject"] = "Receipt"
        mail.set_content("Regular order")
        mail.add_alternative("<p>" + alternative + "</p>", subtype="html")
        for name, data in zip(("bill.csv", "bill.csv", last_name), self.files):
            mail.add_attachment(data, maintype="text", subtype="csv", filename=name)
        super().__init__(mail.as_bytes())
        self.parts = [part.as_bytes().split(b"\r\n\r\n", 1) for part in mail.iter_parts()]
        body = '(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 15 1)("TEXT" "HTML" NIL NIL NIL "7BIT" 22 1) "ALTERNATIVE")'
        attachments = "".join(f'("TEXT" "CSV" NIL NIL NIL "BASE64" {len(data)} 1 NIL '
                              '("ATTACHMENT" ("FILENAME" "bill (order).csv")) NIL)' for _, data in self.parts[1:])
        self.structure = f'({body}{attachments} "MIXED" NIL NIL NIL)'

    def uid(self, name, *args):
        if name != "FETCH" or args[1] in (INFO, BODY):
            return super().uid(name, *args)
        self.calls.append((name, *args))
        uid, fields = args
        tag = f"1 (UID {uid} EMAILID ({self.identity})"
        if fields == "(UID EMAILID BODYSTRUCTURE)":
            return "OK", [f"{tag} BODYSTRUCTURE {self.structure})".encode()]
        match = re.fullmatch(r"\(UID EMAILID BODY\.PEEK\[(HEADER|[1-9](?:\.MIME)?)\](?: BINARY\.SIZE\[[2-9]\])?\)", fields)
        assert match
        section = match[1]
        if section == "HEADER":
            raw = self.raw.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
        else:
            index = int(section[0])
            header, raw = self.parts[index-1]
            if section.endswith(".MIME"):
                raw = header + b"\r\n\r\n"
                if index > 1:
                    tag += f" BINARY.SIZE[{index}] {len(self.files[index-2])}"
            elif index > 1:
                self.transfers.append(index)
        return "OK", [(f"{tag} BODY[{section}] {{{len(raw)}}}".encode(), raw), b")"]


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
    def test_deferred_parts_screened_once_and_fetched_only_after_selection(self):
        mailbox, provider = SectionMailbox(), ImapBackend()
        service = Guard(provider, Policy(attachments=True))
        with patch.object(provider, "_connect", return_value=nullcontext(mailbox)), \
                patch("guard.documents.convert", return_value={"status": "invalid"}) as convert:
            row, = service.search(max_results=1)["emails"]
            key = row["id"]
            self.assertTrue(row["has_attachments"])
            self.assertNotIn("attachments", row)
            message = service.read(key)
            self.assertEqual(message["body"], "Regular order")
            files = message["attachments"]
            ids = [f["attachment_id"] for f in files]
            self.assertEqual(len(set(ids)), 3)
            self.assertEqual([f["size"] for f in files], list(map(len, mailbox.files)))
            self.assertEqual(service.attachments(key)["attachments"], files)
            limited = service.attachment_previews(key, [ids[0], "0"*64], max_chars=1)
            self.assertEqual([r["status"] for r in limited["results"]], ["limit", "not_found"])
            self.assertFalse(mailbox.transfers)
            convert.assert_not_called()
            result = service.attachment_previews(key, [ids[2], ids[0]])
            self.assertEqual([r["attachment_id"] for r in result["results"]], [ids[2], ids[0]])
            self.assertEqual(mailbox.transfers, [2, 4])
            self.assertCountEqual([c.args[0] for c in convert.call_args_list], [mailbox.files[0], mailbox.files[2]])
            service.attachment_preview(key, ids[1])
            self.assertEqual(mailbox.transfers, [2, 4, 3])
            self.assertNotIn(BODY, [call[-1] for call in mailbox.calls])
            mailbox.identity = "object-B"
            self.assertEqual(service.attachment_previews(key, [ids[0]])["results"][0]["status"], "not_found")
            self.assertEqual(mailbox.transfers, [2, 4, 3])
            self.assertEqual(convert.call_count, 3)

    def test_no_part_transfer_on_hidden_or_filename_signal(self):
        for mailbox in (SectionMailbox("Reset your password"), SectionMailbox(last_name="verification code.csv")):
            provider = ImapBackend()
            service = Guard(provider, Policy(attachments=True))
            key = _encode_id("INBOX", 3, 7)
            with patch.object(provider, "_connect", return_value=nullcontext(mailbox)), \
                    patch("guard.documents.convert") as convert:
                self.assertTrue(service.read(key)["security_withheld"])
                result = service.attachment_previews(key, ["0"*64, "1"*64])
                self.assertEqual([r["status"] for r in result["results"]], ["withheld"]*2)
                self.assertFalse(mailbox.transfers)
                self.assertNotIn(BODY, [call[-1] for call in mailbox.calls])
                convert.assert_not_called()

    def test_unverifiable_layout_or_originals_require_one_full_mime_per_request(self):
        for case in ("originals", "no_identity", "literal", "size"):
            mailbox, provider = SectionMailbox(), ImapBackend()
            if case == "no_identity":
                mailbox.capabilities = ("BINARY",)
            elif case == "literal":
                mailbox.structure = '({35}'
            elif case == "size":
                mailbox.structure = mailbox.structure.replace('"BASE64" 22', '"BASE64" 23')
            service = Guard(provider, Policy(attachments=True, originals=case == "originals"))
            key = _encode_id("INBOX", 3, 7)
            with self.subTest(case=case), patch.object(provider, "_connect", return_value=nullcontext(mailbox)), \
                    patch("guard.documents.convert", return_value={"status": "invalid"}) as convert:
                ids = [f["attachment_id"] for f in service.read(key)["attachments"]]
                self.assertEqual(sum(c[-1] == BODY for c in mailbox.calls), 1)
                mailbox.calls.clear()
                service.attachment_previews(key, ids[:2])
                self.assertEqual(sum(c[-1] == BODY for c in mailbox.calls), 1)
                self.assertCountEqual([c.args[0] for c in convert.call_args_list], mailbox.files[:2])
                self.assertFalse(mailbox.transfers)

    def test_incomplete_selected_payload_never_reaches_converter(self):
        mailbox, provider = SectionMailbox(), ImapBackend()
        service = Guard(provider, Policy(attachments=True))
        key = _encode_id("INBOX", 3, 7)
        with patch.object(provider, "_connect", return_value=nullcontext(mailbox)), \
                patch("guard.documents.convert") as convert:
            file = service.read(key)["attachments"][0]
            raw = mailbox.parts[1][1]
            mailbox.parts[1][1] = b"!" * len(raw)
            with self.assertRaises(ValueError):
                service.attachment_previews(key, [file["attachment_id"]])
            convert.assert_not_called()

    def test_command_allowlist(self):
        client = object.__new__(ReadOnlyIMAP)
        forbidden = [("SELECT", "INBOX"), ("AUTHENTICATE", "EXTERNAL"), ("FETCH", "1", "(BODY[])"),
                     ("UID", "FETCH", "1", "(RFC822)"), ("UID", "FETCH", "1", "(BODY[TEXT])"),
                     ("UID", "SEARCH", "foo\r\nbar"), ("EXAMINE", "x\nx"), ("UID", "FETCH", "1:*", BODY),
                     ("UID", "FETCH", "1", "(UID EMAILID BODY[2])"), ("UID", "FETCH", "1", "(UID EMAILID BODY.PEEK[50])")]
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
        and_q = parse_query('from:acme.cz AND (subject:smlouva OR to:legal@acme.cz) AND filename:pdf -filename:draft')
        self.assertEqual(list(map(render, and_q.keys)),
                         ['FROM "acme.cz"', 'OR (SUBJECT "smlouva") (TO "legal@acme.cz")'])
        self.assertEqual(and_q.filenames, [(False, ("pdf",)), (True, ("draft",))])
        self.assertEqual(parse_query('filename:(pdf OR docx)').filenames, [(False, ("pdf", "docx"))])
        self.assertEqual(render(parse_query('-(spam OR promo)').keys[0]), 'NOT (OR (TEXT "spam") (TEXT "promo"))')
        self.assertEqual(render(parse_query('(from:alice AND to:bob) OR cc:carol').keys[0]),
                         'OR (FROM "alice" TO "bob") (CC "carol")')
        self.assertEqual(render(parse_query('cc:carol OR (from:alice AND to:bob)').keys[0]),
                         'OR (CC "carol") (FROM "alice" TO "bob")')
        self.assertEqual(render(parse_query('-(from:alice AND to:bob)').keys[0]),
                         'NOT (FROM "alice" TO "bob")')
        for text in ["unknown:term", "after:2031/02/29", "OR", "one OR", "AND", "one AND", "a OR AND b",
                     "subject:hello\nworld", "newer_than:99999y", "x " * 65,
                     " ".join(["(a | b | c | d)"] * 17)]:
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
        env = {"IMAP_HOST": "imap.seznam.cz", "IMAP_VAULT_URL": "https://example.vault.azure.net/"}
        with patch.dict("os.environ", env, clear=True), patch("guard.imap.ReadOnlyIMAP") as client, \
                patch("guard.imap.key_vault_secret", side_effect=["user@example.org", "dummy"]) as lookup:
            connection = client.return_value.__enter__.return_value
            connection.capabilities = ("IMAP4REV1",)
            connection.capability.return_value = "OK", [b"IMAP4rev1 OBJECTID binary"]
            with ImapBackend()._connect() as authenticated:
                self.assertEqual(authenticated.capabilities, ("IMAP4REV1", "OBJECTID", "BINARY"))
            self.assertEqual(client.call_args.args, ("imap.seznam.cz", 993))
            self.assertTrue(client.call_args.kwargs["ssl_context"].check_hostname)
            self.assertEqual(lookup.call_count, 2)
            connection.login.assert_called_once_with('"user@example.org"', "dummy")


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

    def test_rate_limited_exhaustion_and_no_retry_mode(self):
        too_many = dict(isError=True, content=[dict(text="Too many requests sent to the Gmail API (private)")])
        structured = dict(content=[dict(text='{"error":"Too many requests"}')])
        http_429 = lambda: HTTPError(self.url, 429, "Too Many Requests (private)", {}, None)
        ok = dict(content=[dict(text='{"Id":"abc"}')])

        # Exhausted "too many requests" (isError and structured JSON) sleeps (2, 5, 10) and raises RateLimited.
        for reply in (too_many, structured):
            with self.subTest(reply=reply):
                client = GatewayClient(self.url, allow_retries=True)
                with patch.object(client, "_post", side_effect=[{}, None, reply, reply, reply, reply]), \
                        patch("guard.gmail.time.sleep") as sleep:
                    with self.assertRaises(RateLimited) as raised:
                        client.call("gmail_GetEmail", {"id": "abc"})
                    self.assertEqual(raised.exception.args, ())
                    self.assertNotIn("private", str(raised.exception))
                    self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 5, 10])

        # Transient HTTP 429 retries and recovers; exhausted HTTP 429 raises RateLimited without leaking context.
        client = GatewayClient(self.url, allow_retries=True)
        with patch.object(client, "_post", side_effect=[{}, None, http_429(), ok]), \
                patch("guard.gmail.time.sleep") as sleep:
            self.assertEqual(client.call("gmail_GetEmail", {"id": "abc"}), {"Id": "abc"})
            sleep.assert_called_once_with(2)

        client = GatewayClient(self.url, allow_retries=True)
        with patch.object(client, "_post", side_effect=[{}, None, http_429(), http_429(), http_429(), http_429()]), \
                patch("guard.gmail.time.sleep") as sleep:
            with self.assertRaises(RateLimited) as raised:
                client.call("gmail_GetEmail", {"id": "abc"})
            self.assertEqual(raised.exception.args, ())
            self.assertIsNone(raised.exception.__cause__)
            self.assertTrue(raised.exception.__suppress_context__)
            self.assertEqual([c.args[0] for c in sleep.call_args_list], [2, 5, 10])

        # Non-rate-limit tool errors still fail immediately with RuntimeError.
        client = GatewayClient(self.url, allow_retries=True)
        with patch.object(client, "_post", side_effect=[{}, None, dict(isError=True, content=[dict(text="Internal error")])]), \
                patch("guard.gmail.time.sleep") as sleep:
            self.assertRaises(RuntimeError, client.call, "gmail_GetEmail", {"id": "abc"})
            sleep.assert_not_called()

        # allow_retries=False never sleeps or restarts, and maps 429/"too many requests" directly to RateLimited.
        for fault, expected in ((too_many, RateLimited), (http_429(), RateLimited),
                                (HTTPError(self.url, 503, "Unavailable", {}, None), RuntimeError),
                                (TimeoutError("private"), RuntimeError)):
            with self.subTest(allow_retries=False, expected=expected.__name__):
                client = GatewayClient(self.url, allow_retries=False)
                with patch.object(client, "_post", side_effect=[{}, None, fault]) as send, \
                        patch("guard.gmail.time.sleep") as sleep:
                    self.assertRaises(expected, client.call, "gmail_GetEmail", {"id": "abc"})
                    self.assertEqual([c.args[0] for c in send.call_args_list],
                                     ["initialize", "notifications/initialized", "tools/call"])
                    sleep.assert_not_called()

    def test_identity_and_secret_lookup(self):
        env = {"IDENTITY_ENDPOINT": "http://127.0.0.1/identity", "IDENTITY_HEADER": "test-only"}
        responses = [Response(dict(access_token="fake", expires_on=4102444800)), Response(dict(value="sample"))]
        with patch.dict("os.environ", env, clear=True), patch.dict(azure._tokens, clear=True), \
                patch.object(azure, "open_request", side_effect=responses) as send:
            self.assertEqual(azure.key_vault_secret("https://example.vault.azure.net", "imap-user"), "sample")
            self.assertIn("resource=https%3A%2F%2Fvault.azure.net", send.call_args_list[0].args[0].full_url)
            self.assertEqual(send.call_args_list[1].args[0].get_header("Authorization"), "Bearer fake")
            self.assertRaises(ValueError, azure.key_vault_secret, "http://example.org", "imap-user")
