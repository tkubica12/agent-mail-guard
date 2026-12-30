"""Generated documents only. No office applications, external files or live mailbox."""

import base64
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import Mock, patch

from waitress import create_server

from converter import extract, serve, subprocess_reader
from guard import documents, native_reader
from guard.gmail import GmailBackend
from guard.http import dispatch
from guard.imap import ImapBackend, _encode_id
from guard.model import Attachment, Message, NotFound
from guard.service import Guard, Policy
from test_exceptions import REQUEST, Kit, google, post, settings
from test_policy import Fake, PAN, RC
from test_providers import Mailbox


def zipped(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return stream.getvalue()


def office(kind, parts):
    prefix, main = ("wordprocessingml.document", "word/document.xml") if kind == "docx" else (
        "spreadsheetml.sheet", "xl/workbook.xml")
    types = (f'<Types><Override PartName="/{main}" '
             f'ContentType="application/vnd.openxmlformats-officedocument.{prefix}.main+xml"/></Types>')
    return zipped({"[Content_Types].xml": types, "_rels/.rels": "<Relationships/>", **parts})


def word(**extra):
    body = f'''<w:document xmlns:w="{extract.WORD[1:-1]}"><w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Česká faktura</w:t></w:r>
    <w:r><w:rPr><w:vanish/></w:rPr><w:t>invisible</w:t></w:r></w:p>
    <w:tbl><w:tr><w:tc><w:p><w:r><w:t>Položka</w:t></w:r></w:p></w:tc>
    <w:tc><w:p><w:r><w:t>Cena</w:t></w:r></w:p></w:tc></w:tr>
    <w:tr><w:tc><w:p><w:r><w:t>Čaj</w:t></w:r></w:p></w:tc>
    <w:tc><w:p><w:r><w:t>40 Kč</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
    </w:body></w:document>'''
    return office("docx", {"word/document.xml": body, **extra})


def workbook():
    return office("xlsx", {
        "xl/workbook.xml": f'''<workbook xmlns="{extract.SHEET[1:-1]}" xmlns:r="{extract.REL[1:-3]}">
          <sheets><sheet name="Platby" r:id="one"/><sheet name="private" state="veryHidden" r:id="two"/>
          </sheets></workbook>''',
        "xl/_rels/workbook.xml.rels": '<Relationships><Relationship Id="one" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": f'''<worksheet xmlns="{extract.SHEET[1:-1]}">
          <cols><col min="2" max="2" hidden="1"/></cols><sheetData>
          <row r="2"><c r="A2" t="inlineStr"><is><t>Čaj</t></is></c><c r="B2"><v>private</v></c>
          <c r="C2"><v>covered by the merge</v></c></row>
          <row r="3" hidden="1"><c r="C3"><v>private</v></c></row>
          <row r="4"><c r="A4"><f>SUM(A1:A3)</f><v>56</v></c><c r="C4"><f>private</f></c></row>
          </sheetData><mergeCells><mergeCell ref="A2:C2"/></mergeCells></worksheet>'''})


def pdf(*pages, catalog_extra="", page_extra="", raw_streams=None, extra_objects=()):
    stream_bodies = raw_streams if raw_streams is not None else [f"BT /F1 12 Tf 32 700 Td ({text}) Tj ET" for text in pages]
    objects = [f"<< /Type /Catalog /Pages 2 0 R {catalog_extra} >>",
               "<< /Type /Pages /Count %d /Kids [%s] >>" % (
                   len(stream_bodies), " ".join(f"{4+i*2} 0 R" for i in range(len(stream_bodies)))),
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for i, body in enumerate(stream_bodies):
        objects.append("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] "
                       "/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R %s >>" % (5 + 2*i, page_extra))
        objects.append(f"<< /Length {len(body)} >>\nstream\n{body}\nendstream")
    objects.extend(extra_objects)
    raw = "%PDF-1.7\n"
    xref = f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n"
    for i, obj in enumerate(objects, 1):
        xref += f"{len(raw):010d} 00000 n \n"
        raw += f"{i} 0 obj\n{obj}\nendobj\n"
    return (raw + xref + f"trailer\n<< /Root 1 0 R /Size {len(objects)+1} >>\nstartxref\n{len(raw)}\n%%EOF").encode()


CSV = "Položka;Cena\nČaj;40,00 Kč\n".encode()


def parsed(data, kind, member):
    return json.loads(extract.response(data, kind, member))


def sample_guard(*files, detector=None, policy=Policy(attachments=True)):
    msg = Message("test", "Invoice", text="Regular order", attachments=[
        Attachment(name, "application/octet-stream", content) for name, content in files])
    return Guard(Fake(msg), policy, detector)


class Documents(unittest.TestCase):
    def setUp(self):
        self.convert = self.enterContext(patch("guard.documents.convert", side_effect=parsed))

    def preview(self, name, data, detector=None, limit=20000):
        g = sample_guard((name, data), detector=detector)
        item = g.read("test")["attachments"][0]
        return g.attachment_preview("test", item["attachment_id"], max_chars=limit)

    def test_pages_headings_tables_and_visible_cells(self):
        result = self.preview("a.pdf", pdf("Invoice 2167", "Tea 40.00"))
        self.assertIn("## Page 2\n\nTea 40.00", result["markdown"])
        self.assertEqual(self.preview("a.pdf", pdf(""))["status"], "no_text")
        result = self.preview("a.docx", word())
        self.assertIn("# Česká faktura", result["markdown"])
        self.assertIn("| Čaj | 40 Kč |", result["markdown"])
        self.assertNotIn("invisible", str(result))
        sheet = self.preview("a.xlsx", workbook())["sheets"][0]
        self.assertEqual(sheet, dict(name="Platby", range="A2:C4", merges=["A2:C2"],
                                     cells=[["A2", "Čaj"], ["A4", "[cached] 56"], ["C4", "[no cached result]"]]))
        sheet = self.preview("a.csv", CSV + b"=AB();60\n")["sheets"][0]
        self.assertEqual(sheet["rows"][1:], [["Čaj", "40,00 Kč"], ["[formula omitted]", "60"]])

    def test_member_selection_and_sanitization(self):
        data = zipped({"bills/a.docx": word(), "other.csv": b"test,amount\nprivate,10",
                       "nested.zip": zipped({"other": "private"}), "scan.png": b"image",
                       f"card-{PAN}.pdf": pdf("Account recovery")})
        g = sample_guard(("docs.zip", data))
        key = g.read("test")["attachments"][0]["attachment_id"]
        result = g.attachment_preview("test", key)
        self.assertNotIn(PAN, str(result))
        a, b, nested, scan, blocked = result["members"]
        self.assertEqual([nested["status"], scan["status"]], ["unsupported"]*2)
        first = g.attachment_preview("test", key, a["member_id"])
        self.assertIn("Čaj", first["markdown"])
        self.assertNotIn("private", str(first))
        self.assertNotIn("other.csv", str(first))
        self.assertNotIn("Čaj", str(g.attachment_preview("test", key, b["member_id"])))
        self.assertEqual(g.attachment_preview("test", key, blocked["member_id"])["status"], "withheld")
        self.assertEqual(g.attachment_preview("test", key, nested["member_id"])["status"], "unsupported")
        self.assertRaises(NotFound, g.attachment_preview, "test", key, "0"*64)
        g.provider.messages["test"].attachments[0].content += b"x"
        self.assertRaises(NotFound, g.attachment_preview, "test", key, a["member_id"])

    def test_nested_document_policy_detector_and_restricted_calls(self):
        data = zipped({"parcel.csv": b"Tracking,PIN\nTR97381,378391", "second.csv": b"item,amount\nmarker,100"})
        detector = Mock()
        detector.attack.side_effect = lambda text: "marker" in text
        guard = sample_guard(("documents.zip", data), detector=detector)
        key = guard.read("test")["attachments"][0]["attachment_id"]
        first, second = guard.attachment_preview("test", key)["members"]
        result = guard.attachment_preview("test", key, first["member_id"])
        self.assertIn("TR97381", str(result))
        self.assertNotIn("378391", str(result) + str(detector.attack.call_args_list))
        self.assertEqual(guard.attachment_preview("test", key, second["member_id"])["security_category"], "document_attack")
        guard.provider.messages["test"].subject = "Verify your account"
        self.convert.reset_mock()
        self.assertEqual(guard.attachment_preview("test", key, first["member_id"])["status"], "withheld")
        self.convert.assert_not_called()

    def test_converter_cannot_supply_raw_response_fields(self):
        self.convert.side_effect = None
        self.convert.return_value = dict(status="ok", blocks=[["page", "Order 717"]], content_base64="private")
        self.assertNotIn("private", str(self.preview("a.pdf", b"test")))
        self.convert.return_value = dict(status="ok", blocks=[["page", "private"]])
        with self.assertRaises(ValueError):
            self.preview("a.csv", CSV)

    def test_extracted_plain_text_columns(self):
        self.convert.side_effect = None
        self.convert.return_value = dict(status="ok", blocks=[["page", "Tracking PIN\nT123456 457156\nT38931 293719"]])
        result = self.preview("parcel.pdf", b"test")
        self.assertIn("original delivery notice", result["pickup_note"])
        for public in ("T123456", "T38931"):
            self.assertIn(public, result["markdown"])
        for secret in ("457156", "293719"):
            self.assertNotIn(secret, str(result))

    def test_repeated_value_in_archive_names_and_overlapping_card(self):
        data = zipped({"pickup-pin-392176.pdf": pdf("Other"), "392176.csv": b"item,amount\ncode,392176"})
        g = sample_guard(("parcel.zip", data))
        key = g.read("test")["attachments"][0]["attachment_id"]
        listing = g.attachment_preview("test", key)
        document = g.attachment_preview("test", key, listing["members"][1]["member_id"])
        self.assertNotIn("392176", str([listing, document]))
        self.assertNotIn("pickup-pin", str(document))
        self.assertIn("amount", str(document))
        result = self.preview("parcel.csv", f"Tracking,PIN,Card\nT71309,{PAN[:4]},{PAN}".encode())
        self.assertNotIn(PAN[4:], str(result))
        self.assertIn("T71309", str(result))

    def test_signed_and_layered_pdf_and_tr3_handling(self):
        # Digitally signed and layered PDFs (/AcroForm + /OCProperties) extract visible page text.
        signed = pdf("Faktura NOVORENT 2026-001", catalog_extra="/AcroForm << /Fields [] /SigFlags 3 >> /OCProperties << /OCGs [] >>")
        result = self.preview("signed.pdf", signed)
        self.assertEqual(result["status"], "ok")
        self.assertIn("Faktura NOVORENT 2026-001", result["markdown"])

        # Normal page with Tr=3 signature stamp or invisible text ignores Tr=3 characters.
        mixed = pdf(raw_streams=[
            "BT /F1 12 Tf 32 700 Td 0 Tr (Visible invoice 400 CZK) Tj "
            "32 680 Td 3 Tr (Hidden signature stamp secret) Tj 0 Tr ET"
        ])
        result = self.preview("mixed.pdf", mixed)
        self.assertEqual(result["status"], "ok")
        self.assertIn("Visible invoice 400 CZK", result["markdown"])
        self.assertNotIn("Hidden signature stamp secret", result["markdown"])

        # Pure OCR scanned page (only Tr=3 text) extracts text and still runs full screening/redaction/detector.
        detector = Mock()
        detector.attack.return_value = False
        ocr = pdf(raw_streams=["BT /F1 12 Tf 32 700 Td 3 Tr (OCR Parcel Tracking TR97381 PIN: 459133) Tj ET"])
        result = self.preview("ocr.pdf", ocr, detector=detector)
        self.assertEqual(result["status"], "ok")
        self.assertIn("TR97381", result["markdown"])
        self.assertNotIn("459133", str(result))
        self.assertIn("pickup_note", result)
        detector.attack.assert_called()

        detector.attack.side_effect = lambda text: "TR97381" in text
        blocked_ocr = self.preview("ocr.pdf", ocr, detector=detector)
        self.assertEqual(blocked_ocr["status"], "withheld")
        self.assertEqual(blocked_ocr["security_category"], "document_attack")

        ocr_reset = pdf(raw_streams=["BT /F1 12 Tf 32 700 Td 3 Tr (Reset your password now) Tj ET"])
        self.assertEqual(self.preview("ocr_reset.pdf", ocr_reset)["security_category"], "password_reset")

        # Dangerous PDF features remain strictly blocked.
        for name, bad in (
            ("openaction", pdf("ok", catalog_extra="/OpenAction << /S /JavaScript /JS (app.alert(1)) >>")),
            ("catalog_aa", pdf("ok", catalog_extra="/AA << /WC << /S /JavaScript /JS (1) >> >>")),
            ("page_aa", pdf("ok", page_extra="/AA << /O << /S /JavaScript /JS (1) >> >>")),
            ("names_js", pdf("ok", catalog_extra="/Names << /JavaScript << /Names [] >> >>")),
            ("names_embedded", pdf("ok", catalog_extra="/Names << /EmbeddedFiles << /Names [] >> >>")),
            ("collection", pdf("ok", catalog_extra="/Collection << >>")),
            ("af", pdf("ok", catalog_extra="/AF []")),
            ("tr8", pdf(raw_streams=["BT /F1 12 Tf 32 700 Td 8 Tr (bad) Tj ET"])),
            ("tr_neg", pdf(raw_streams=["BT /F1 12 Tf 32 700 Td -1 Tr (bad) Tj ET"])),
        ):
            with self.subTest(case=name):
                res = self.preview(name + ".pdf", bad)
                self.assertEqual(res["status"], "unsupported")

    def test_passive_open_action_and_clipping_text_rendering_modes(self):
        # Passive ISO 32000 explicit destination arrays in /OpenAction are allowed.
        for name, cat, extra in (
            ("fith_null", "/OpenAction [4 0 R /FitH null]", ()),
            ("fith_int", "/OpenAction [4 0 R /FitH 792]", ()),
            ("fith_float", "/OpenAction [4 0 R /FitH 792.5]", ()),
            ("xyz_vals", "/OpenAction [4 0 R /XYZ 0 800 1.5]", ()),
            ("xyz_nulls", "/OpenAction [4 0 R /XYZ null null null]", ()),
            ("fit", "/OpenAction [4 0 R /Fit]", ()),
            ("fitb", "/OpenAction [4 0 R /FitB]", ()),
            ("fitv", "/OpenAction [4 0 R /FitV 0]", ()),
            ("fitbh", "/OpenAction [4 0 R /FitBH null]", ()),
            ("fitbv", "/OpenAction [4 0 R /FitBV 12.5]", ()),
            ("fitr", "/OpenAction [4 0 R /FitR 0 0 600 800]", ()),
            ("indirect_dest", "/OpenAction 6 0 R", ("[4 0 R /FitH 7 0 R]", "750.5")),
        ):
            with self.subTest(allowed_open_action=name):
                res = self.preview(name + ".pdf", pdf("Predpis zaloh SVJ 2026", catalog_extra=cat, extra_objects=extra))
                self.assertEqual(res["status"], "ok")
                self.assertIn("Predpis zaloh SVJ 2026", res["markdown"])

        # Action dictionaries, named destinations, and malformed arrays stay strictly unsupported.
        for name, cat, extra in (
            ("js_dict", "/OpenAction << /S /JavaScript /JS (app.alert(1)) >>", ()),
            ("launch_dict", "/OpenAction << /S /Launch /F (cmd.exe) >>", ()),
            ("uri_dict", "/OpenAction << /S /URI /URI (https://evil.example) >>", ()),
            ("submit_dict", "/OpenAction << /S /SubmitForm /F (https://evil.example) >>", ()),
            ("goto_dict", "/OpenAction << /S /GoTo /D [4 0 R /Fit] >>", ()),
            ("gotor_dict", "/OpenAction << /S /GoToR /F (other.pdf) /D [0 /Fit] >>", ()),
            ("named_dict", "/OpenAction << /S /Named /N /NextPage >>", ()),
            ("indirect_action_dict", "/OpenAction 6 0 R", ("<< /S /GoTo /D [4 0 R /Fit] >>",)),
            ("string_dest", "/OpenAction (Chapter1)", ()),
            ("literal_dest", "/OpenAction /Chapter1", ()),
            ("dangling_ref", "/OpenAction 99 0 R", ()),
            ("empty_array", "/OpenAction []", ()),
            ("short_array", "/OpenAction [4 0 R]", ()),
            ("int_page", "/OpenAction [0 /Fit]", ()),
            ("pages_not_page", "/OpenAction [2 0 R /Fit]", ()),
            ("font_not_page", "/OpenAction [3 0 R /Fit]", ()),
            ("unknown_mode", "/OpenAction [4 0 R /JavaScript]", ()),
            ("fit_extra_arg", "/OpenAction [4 0 R /Fit 0]", ()),
            ("fitb_extra_arg", "/OpenAction [4 0 R /FitB 0]", ()),
            ("fith_missing_arg", "/OpenAction [4 0 R /FitH]", ()),
            ("fith_extra_arg", "/OpenAction [4 0 R /FitH 0 1]", ()),
            ("xyz_too_few", "/OpenAction [4 0 R /XYZ 0 0]", ()),
            ("xyz_too_many", "/OpenAction [4 0 R /XYZ 0 0 0 0]", ()),
            ("fitr_too_few", "/OpenAction [4 0 R /FitR 0 0 100]", ()),
            ("bool_true_param", "/OpenAction [4 0 R /FitH true]", ()),
            ("bool_false_param", "/OpenAction [4 0 R /FitH false]", ()),
            ("string_param", "/OpenAction [4 0 R /FitH (abc)]", ()),
            ("dict_param", "/OpenAction [4 0 R /XYZ 0 0 << /S /JavaScript /JS (1) >>]", ()),
            ("list_param", "/OpenAction [4 0 R /FitH [1]]", ()),
            ("orphan_page_with_aa", "/OpenAction [6 0 R /Fit]",
             ("<< /Type /Page /AA << /O << /S /JavaScript /JS (1) >> >> >>",)),
        ):
            with self.subTest(blocked_open_action=name):
                res = self.preview(name + ".pdf", pdf("ok", catalog_extra=cat, extra_objects=extra))
                self.assertEqual(res["status"], "unsupported")

        from pdfminer.psparser import PSLiteral
        page_dict = {"Type": PSLiteral("Page")}
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            self.assertFalse(extract._is_passive_open_action([page_dict, PSLiteral("FitH"), bad_float]))

        # Clipping visible modes Tr=4/5/6 extract visible text.
        for mode in (4, 5, 6):
            with self.subTest(visible_tr=mode):
                doc_pdf = pdf(raw_streams=[f"BT /F1 12 Tf 32 700 Td {mode} Tr (Clipped visible {mode}) Tj ET"])
                res = self.preview(f"tr{mode}.pdf", doc_pdf)
                self.assertEqual(res["status"], "ok")
                self.assertIn(f"Clipped visible {mode}", res["markdown"])

        # Tr=7 is invisible: ignored alongside visible text, and OCR-extracted with full screening when alone.
        mixed_tr7 = pdf(raw_streams=[
            "BT /F1 12 Tf 32 700 Td 4 Tr (Visible clipped 400 CZK) Tj "
            "32 680 Td 7 Tr (Hidden clipped layer secret) Tj 0 Tr ET"
        ])
        res = self.preview("mixed_tr7.pdf", mixed_tr7)
        self.assertEqual(res["status"], "ok")
        self.assertIn("Visible clipped 400 CZK", res["markdown"])
        self.assertNotIn("Hidden clipped layer secret", res["markdown"])

        detector = Mock()
        detector.attack.return_value = False
        ocr_tr7 = pdf(raw_streams=["BT /F1 12 Tf 32 700 Td 7 Tr (OCR Clip Tracking TR97381 PIN: 459133) Tj ET"])
        res = self.preview("ocr_tr7.pdf", ocr_tr7, detector=detector)
        self.assertEqual(res["status"], "ok")
        self.assertIn("TR97381", res["markdown"])
        self.assertNotIn("459133", str(res))
        self.assertIn("pickup_note", res)
        detector.attack.assert_called()

        ocr_tr7_reset = pdf(raw_streams=["BT /F1 12 Tf 32 700 Td 7 Tr (Reset your password now) Tj ET"])
        self.assertEqual(self.preview("ocr_tr7_reset.pdf", ocr_tr7_reset)["security_category"], "password_reset")

        # Out-of-range Tr=8 remains strictly unsupported.
        tr8 = pdf(raw_streams=["BT /F1 12 Tf 32 700 Td 8 Tr (Out of range) Tj ET"])
        self.assertEqual(self.preview("tr8.pdf", tr8)["status"], "unsupported")

    def test_docx_external_hyperlinks_and_styles_vanish_handling(self):
        w = extract.WORD[1:-1]
        r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        rels = f'''<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
          <Relationship Id="rId1" Type="{r}/hyperlink" Target="https://novorent.example.cz/invoice?secret=1" TargetMode="External"/>
          <Relationship Id="rId2" Type="{r}/hyperlink" Target="http://novorent.example.cz/terms" TargetMode="External"/>
          <Relationship Id="rId3" Type="{r}/hyperlink" Target="mailto:billing@novorent.example.cz" TargetMode="External"/>
        </Relationships>'''
        styles = f'''<w:styles xmlns:w="{w}">
          <w:style w:type="character" w:styleId="HiddenBase"><w:rPr><w:vanish/></w:rPr></w:style>
          <w:style w:type="character" w:styleId="HiddenChild"><w:basedOn w:val="HiddenBase"/></w:style>
          <w:style w:type="paragraph" w:styleId="HiddenPara"><w:rPr><w:webHidden/></w:rPr></w:style>
          <w:style w:type="character" w:styleId="VisibleOverride"><w:basedOn w:val="HiddenBase"/><w:rPr><w:vanish w:val="0"/></w:rPr></w:style>
        </w:styles>'''
        doc_xml = f'''<w:document xmlns:w="{w}" xmlns:r="{r}"><w:body>
          <w:p>
            <w:r><w:t>Contract with </w:t></w:r>
            <w:hyperlink r:id="rId1">
              <w:r><w:t>NOVORENT Portal</w:t></w:r>
              <w:r><w:rPr><w:vanish/></w:rPr><w:t>link-hidden</w:t></w:r>
            </w:hyperlink>
            <w:r><w:t> and </w:t></w:r>
            <w:hyperlink r:id="rId3"><w:r><w:t>billing desk</w:t></w:r></w:hyperlink>
          </w:p>
          <w:p>
            <w:r><w:t>Visible line </w:t></w:r>
            <w:r><w:rPr><w:rStyle w:val="HiddenBase"/></w:rPr><w:t>style-hidden-1</w:t></w:r>
            <w:r><w:rPr><w:rStyle w:val="HiddenChild"/></w:rPr><w:t>style-hidden-2</w:t></w:r>
            <w:r><w:rPr><w:specVanish/></w:rPr><w:t>spec-hidden</w:t></w:r>
            <w:r><w:rPr><w:rStyle w:val="VisibleOverride"/></w:rPr><w:t>visible-override</w:t></w:r>
          </w:p>
          <w:p><w:pPr><w:pStyle w:val="HiddenPara"/></w:pPr><w:r><w:t>para-hidden</w:t></w:r></w:p>
        </w:body></w:document>'''
        good_docx = office("docx", {
            "word/document.xml": doc_xml,
            "word/styles.xml": styles,
            "word/_rels/document.xml.rels": rels,
        })
        result = self.preview("novorent.docx", good_docx)
        self.assertEqual(result["status"], "ok")
        md = result["markdown"]
        self.assertIn("Contract with NOVORENT Portal and billing desk", md)
        self.assertIn("Visible line visible-override", md)
        for forbidden in ("novorent.example.cz", "secret=1", "billing@novorent.example.cz",
                          "link-hidden", "style-hidden-1", "style-hidden-2", "spec-hidden", "para-hidden"):
            self.assertNotIn(forbidden, md)

        # Non-hyperlink external relationships and non-HTTP(S)/mailto schemes remain strictly blocked.
        bad_rels = [
            f'<Relationships><Relationship Id="r1" Type="{r}/attachedTemplate" Target="https://evil.example/t.dotm" TargetMode="External"/></Relationships>',
            f'<Relationships><Relationship Id="r1" Type="{r}/image" Target="https://evil.example/px.png" TargetMode="External"/></Relationships>',
            f'<Relationships><Relationship Id="r1" Type="{r}/oleObject" Target="https://evil.example/o.bin" TargetMode="External"/></Relationships>',
            f'<Relationships><Relationship Id="r1" Type="{r}/hyperlink" Target="file:///etc/passwd" TargetMode="External"/></Relationships>',
            f'<Relationships><Relationship Id="r1" Type="{r}/hyperlink" Target="javascript:alert(1)" TargetMode="External"/></Relationships>',
            f'<Relationships><Relationship Id="r1" Type="{r}/hyperlink" Target="//evil.example/share" TargetMode="External"/></Relationships>',
            '<Relationships><Relationship Id="r1" Target="https://evil.example" TargetMode="External"/></Relationships>',
        ]
        for idx, rel in enumerate(bad_rels):
            with self.subTest(bad_rel=idx):
                self.assertEqual(self.preview("bad.docx", word(**{"word/_rels/document.xml.rels": rel}))["status"], "unsupported")

        # Macros, activeX, embeddings, externalLinks remain strictly blocked.
        for bad_part in ("word/vbaProject.bin", "word/activeX/activeX1.xml", "word/embeddings/item.xml",
                         "word/externalLinks/link1.xml"):
            with self.subTest(bad_part=bad_part):
                self.assertEqual(self.preview("bad.docx", word(**{bad_part: "<x/>"}))["status"], "unsupported")

        # XLSX external hyperlinks stay blocked.
        xlsx_ext = f'<Relationships><Relationship Id="r1" Type="{r}/hyperlink" Target="https://example.org" TargetMode="External"/></Relationships>'
        bad_xlsx = office("xlsx", {
            "xl/workbook.xml": f'<workbook xmlns="{extract.SHEET[1:-1]}" xmlns:r="{extract.REL[1:-3]}"><sheets><sheet name="S" r:id="one"/></sheets></workbook>',
            "xl/_rels/workbook.xml.rels": '<Relationships><Relationship Id="one" Target="worksheets/sheet1.xml"/></Relationships>',
            "xl/worksheets/sheet1.xml": f'<worksheet xmlns="{extract.SHEET[1:-1]}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>',
            "xl/worksheets/_rels/sheet1.xml.rels": xlsx_ext,
        })
        self.assertEqual(self.preview("bad.xlsx", bad_xlsx)["status"], "unsupported")

    def test_invalid_and_bounded_formats(self):
        link = zipfile.ZipInfo("links")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        encrypted = bytearray(zipped({"a.csv": CSV}))
        encrypted[encrypted.index(b"PK\x01\x02")+8] |= 1
        external = '<Relationships><Relationship TargetMode="External" Target="https://example.org"/></Relationships>'
        for raw, kind in [(b"bad", "pdf"), (word(), "xlsx"), (pdf("hello"), "csv"), (pdf(*["page"]*41), "pdf"),
                          (word(**{"word/vbaProject.bin": "data"}), "docx"),
                          (word(**{"word/_rels/document.xml.rels": external}), "docx"),
                          (word(**{"_rels/.rels": external}), "docx"), (zipped({"_rels/.rels": CSV}), "zip"),
                          (zipped({"../a.csv": CSV}), "zip"), (zipped({"A": CSV, "a": CSV}), "zip"),
                          (zipped({"case/file": CSV, "case": CSV}), "zip"), (zipped({link: "a"}), "zip"),
                          (zipped({"a.csv": b"A"*100000}), "zip"), (zipped({str(i): CSV for i in range(33)}), "zip"),
                          (bytes(encrypted), "zip"), (b"a,b\n"*5001, "csv"), (b"not a table", "csv")]:
            with self.subTest(kind=kind, size=len(raw)):
                result = self.preview("a."+kind, raw)
                self.assertIn(result["status"], ("invalid", "unsupported", "encrypted", "limit"))
                self.assertEqual(len(result), 1)
        with patch.object(extract, "MIB", 16):
            self.assertEqual(parsed(zipped({"a.docx": word()}), "zip", 0)["status"], "limit")

    def test_mask_and_assess_before_truncation(self):
        detector = Mock()
        detector.attack.return_value = False
        text = f"Tracking,PIN,Card,RC\nT7291881,329177,{PAN},{RC}"
        result = self.preview("parcel.csv", text.encode(), detector)
        self.assertIn("T7291881", str(result))
        for value in (PAN, RC, "329177"):
            self.assertNotIn(value, str(result) + str(detector.attack.call_args_list))
        result = self.preview("order.csv", ("first,last\n"+PAN[:8]+","+PAN[8:]).encode())
        self.assertNotIn(PAN[:8], str(result))
        detector.attack.side_effect = lambda text: "marker" in text
        for tail, category in (("marker", "document_attack"), ("Reset your password", "password_reset")):
            result = self.preview("a.csv", b"Cost,Order\n" + b"1,Tea\n"*200 + b"2,"+tail.encode(), detector, 500)
            self.assertEqual(result["security_category"], category)
            self.assertNotIn("Tea", str(result))
        detector.attack.side_effect = [False, False, TimeoutError()]
        with self.assertLogs(level="ERROR"):
            self.assertEqual(self.preview("a.csv", CSV, detector)["security_category"], "detector_unavailable")
        self.assertTrue(self.preview("a.csv", b"a,b\n"*300, limit=500)["truncated"])

    def test_real_provider_contracts_and_duplicate_names(self):
        mail = EmailMessage()
        mail.set_content("Receipt")
        files = []
        for content in (CSV, b"item,amount\nSecond,99"):
            mail.add_attachment(content, maintype="text", subtype="csv", filename="table.csv")
            files.append(dict(Name="table.csv", ContentType="text/csv", ContentBytes=base64.b64encode(content).decode()))
        imap, gmail = ImapBackend(), GmailBackend("https://example.org")
        with patch.object(imap, "_connect", return_value=nullcontext(Mailbox(mail.as_bytes()))), \
                patch.object(gmail.client, "call", return_value=dict(Id="abc", Body="Receipt", Attachments=files)):
            for backend, key in ((imap, _encode_id("INBOX", 3, 7)), (gmail, "abc")):
                g = Guard(backend, Policy(attachments=True))
                entries = g.read(key)["attachments"]
                first, second = [entry["attachment_id"] for entry in entries]
                self.assertNotEqual(first, second)
                self.assertNotIn("Second", str(g.attachment_preview(key, first)))
                self.assertIn("Second", str(g.attachment_preview(key, second)))
                self.assertNotIn("content_base64", str(g.attachments(key, True)))


class Broker(unittest.TestCase):
    def test_native_reader_needs_both_opt_ins_and_never_falls_back(self):
        with patch.dict(os.environ, {"WEBSITE_HOSTNAME": "example.org"}, clear=True) as env, \
                patch.object(native_reader, "isolated") as launch, patch.object(serve, "isolated") as local, \
                patch.object(documents, "open_request") as send, patch.object(documents, "managed_identity_token") as token:
            env["MAIL_CONVERTER_NATIVE"] = "true"
            self.assertFalse(post("policy")[1]["attachment_previews"])
            env["MAIL_ATTACHMENT_PREVIEWS"] = "true"
            self.assertEqual(post("policy")[0], 503)
            self.assertRaises(ValueError, documents.convert, CSV, "csv", -1)
            with patch.object(documents, "NATIVE_READER_SHA256", "1"*64):
                for option in ("NATIVE", "PACKAGES", "URL", "TOKEN_FILE", "RESOURCE"):
                    with self.subTest(option=option), patch.dict(env, {"MAIL_CONVERTER_"+option: "invalid"}):
                        self.assertEqual(post("policy")[0], 503)
                        self.assertRaises(ValueError, documents.convert, CSV, "csv", -1)
                env.pop("MAIL_CONVERTER_NATIVE")
                self.assertRaises(KeyError, documents.convert, CSV, "csv", -1)
                env["MAIL_CONVERTER_NATIVE"] = "true"
                guard = sample_guard(("bill.csv", CSV))
                key = guard.read("test")["attachments"][0]["attachment_id"]
                launch.assert_not_called()
                launch.return_value = {**parsed(CSV, "csv", -1), "content_base64": "private"}
                result = guard.attachment_preview("test", key)
                launch.assert_called_once_with(CSV, "csv", -1, "1"*64)
                self.assertIn("Čaj", str(result))
                self.assertNotIn("private", str(result))
                launch.side_effect = RuntimeError("private")
                with self.assertLogs(level="ERROR") as logs:
                    row, = guard.attachment_previews("test", [key])["results"]
                self.assertEqual(row, dict(attachment_id=key, status="unavailable"))
                self.assertNotIn("private", str(logs.output))
            local.assert_not_called()
            token.assert_not_called()
            send.assert_not_called()

    @unittest.skipUnless(os.getenv("MAIL_TEST_NATIVE_ZIP"), "requires a trusted native Linux guard package")
    def test_packaged_reader_matches_reference_and_checks_integrity_before_launch(self):
        bundle = zipped({"a.pdf": pdf("Tea 42"), "other.csv": CSV})
        cases = [(kind, member, base64.b64encode(data).decode(), parsed(data, kind, member))
                 for kind, member, data in (("pdf", -1, pdf("Tea 42")), ("docx", -1, word()),
                                            ("xlsx", -1, workbook()), ("csv", -1, CSV), ("zip", -1, bundle),
                                            ("zip", 0, bundle), ("zip", 1, bundle), ("zip", -1, zipped({"../bad": CSV})))]
        with tempfile.TemporaryDirectory() as root, zipfile.ZipFile(os.environ["MAIL_TEST_NATIVE_ZIP"]) as package:
            package.extractall(root)
            subprocess.run([sys.executable, "-IBS", "-c", """
import base64, json, sys
from pathlib import Path
from unittest.mock import patch
sys.path[:0] = [".", ".python_packages/lib/site-packages"]
from guard.documents import convert
for kind, member, encoded, expected in json.load(sys.stdin):
    assert convert(base64.b64decode(encoded), kind, member) == expected, (kind, member)
assert not {"extract", "converter.extract", "pdfplumber", "pdfminer", "defusedxml"}.intersection(sys.modules)
with patch("subprocess.Popen", side_effect=AssertionError("Unexpected launch")):
    for name in ("allow.bpf", "extract.py", "packages/defusedxml/__init__.py"):
        path = Path("converter") / name
        original = path.read_bytes()
        path.write_bytes(original + b"x")
        try:
            convert(b"item,cost", "csv", -1)
        except RuntimeError:
            pass
        else:
            raise AssertionError(name)
        path.write_bytes(original)
"""], cwd=root, env={"LC_ALL": "C.UTF-8", "MAIL_CONVERTER_NATIVE": "true", "WEBSITE_HOSTNAME": "example.org"},
                           input=json.dumps(cases).encode(), timeout=120, check=True)

    def test_contained_converter_mode_dispatch_and_validation(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {}, clear=True), \
                patch("guard.documents.open_request") as send, \
                patch.object(serve, "isolated") as unshare_launch, \
                patch.object(subprocess_reader, "isolated") as contained_launch:
            packages = Path(temp).resolve()
            for module in ("defusedxml", "pdfplumber"):
                (packages / module).mkdir()
                (packages / module / "__init__.py").touch()
            os.environ["MAIL_CONVERTER_PACKAGES"] = str(packages)
            for mode_val in ("contained", "subprocess"):
                os.environ["MAIL_CONVERTER_MODE"] = mode_val
                contained_launch.reset_mock()
                contained_launch.return_value = parsed(CSV, "csv", -1)
                guard = sample_guard(("bill.csv", CSV))
                key = guard.read("test")["attachments"][0]["attachment_id"]
                self.assertIn("Čaj", str(guard.attachment_preview("test", key)))
                contained_launch.assert_called_once_with(CSV, "csv", -1, packages)
            unshare_launch.assert_not_called()
            send.assert_not_called()

            # Invalid mode or mode without packages fails closed.
            os.environ["MAIL_CONVERTER_MODE"] = "bogus"
            self.assertRaises(ValueError, documents.converter_mode)
            os.environ["MAIL_ATTACHMENT_PREVIEWS"] = "true"
            self.assertEqual(post("policy")[0], 503)
            os.environ["MAIL_CONVERTER_MODE"] = "contained"
            del os.environ["MAIL_CONVERTER_PACKAGES"]
            self.assertRaises(ValueError, documents.converter_mode)

    def test_direct_reader_never_switches_to_http_or_parses_on_failure(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {}, clear=True), \
                patch("guard.documents.open_request") as send, patch.object(serve, "isolated") as launch:
            packages = Path(temp).resolve()
            for module in ("defusedxml", "pdfplumber"):
                (packages/module).mkdir()
                (packages/module/"__init__.py").touch()
            os.environ["MAIL_CONVERTER_PACKAGES"] = str(packages)
            guard = sample_guard(("bill.csv", CSV))
            key = guard.read("test")["attachments"][0]["attachment_id"]
            launch.assert_not_called()
            launch.return_value = extract.response(CSV, "csv")
            self.assertIn("Čaj", str(guard.attachment_preview("test", key)))
            launch.assert_called_once_with(CSV, "csv", -1, packages)
            launch.side_effect = RuntimeError("private")
            with self.assertLogs(level="ERROR") as logs:
                response = guard.attachment_previews("test", [key])
            self.assertEqual(response["results"], [dict(attachment_id=key, status="unavailable")])
            self.assertNotIn("private", str(logs.output))
            for config in (dict(MAIL_CONVERTER_URL="https://example.org/convert"), dict(WEBSITE_HOSTNAME="example.org"),
                           dict(MAIL_TOKEN_FILE=str(packages/"token")), dict(MAIL_CONVERTER_PACKAGES=".")):
                with patch.dict(os.environ, config):
                    self.assertRaises(ValueError, guard.attachment_preview, "test", key)
            self.assertEqual(launch.call_count, 2)
            send.assert_not_called()

    @unittest.skipUnless(os.getenv("MAIL_TEST_READER_PACKAGES"), "requires a dedicated Linux reader install")
    def test_unprivileged_linux_reader(self):
        packages = os.environ["MAIL_TEST_READER_PACKAGES"]
        with patch.dict(os.environ, {"MAIL_CONVERTER_PACKAGES": packages}, clear=True), \
                patch("guard.documents.open_request", side_effect=AssertionError("Unexpected network call")):
            g = sample_guard(("a.pdf", pdf("Tea 42")), ("b.docx", word()), ("c.xlsx", workbook()), ("d.csv", CSV),
                             ("e.zip", zipped({"tea.csv": CSV, "other.pdf": pdf("Paper 70")})))
            keys = [f["attachment_id"] for f in g.read("test")["attachments"]]
            page, doc, sheet, table, archive = g.attachment_previews("test", keys)["results"]
            self.assertIn("Tea 42", page["markdown"])
            self.assertIn("Česká faktura", doc["markdown"])
            self.assertEqual(sheet["sheets"][0]["name"], "Platby")
            self.assertIn("Čaj", str(table["sheets"]))
            self.assertNotIn("Paper 70", str(archive))
            result = g.attachment_preview("test", keys[-1], archive["members"][1]["member_id"])
            self.assertIn("Paper 70", result["markdown"])
            self.assertNotIn("tea.csv", str(result))

    def test_loopback_auth_and_processing_failure(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {}, clear=True):
            token = os.urandom(24).hex()
            path = Path(temp)/"auth"
            path.write_text(token)
            app = serve.application(token.encode(), Path(temp))
            server = create_server(app, host="127.0.0.1", port=0)
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            try:
                os.environ.update(MAIL_CONVERTER_URL=f"http://127.0.0.1:{server.effective_port}/convert",
                                  MAIL_CONVERTER_TOKEN_FILE=str(path))
                g = sample_guard(("data.csv", CSV))
                key = g.read("test")["attachments"][0]["attachment_id"]
                body = json.dumps(dict(message_id="test", attachment_id=key)).encode()
                with patch("guard.http.configured", return_value=g), patch("converter.serve.isolated") as call:
                    call.side_effect = lambda data, kind, member, packages: extract.response(data, kind, member)
                    self.assertIn("Čaj", str(dispatch("attachment_preview", body)[1]))
                    call.side_effect = RuntimeError("private")
                    with self.assertLogs(level="ERROR") as logs:
                        self.assertEqual(dispatch("attachment_preview", body)[0], 502)
                        path.write_text("a"*40)
                        self.assertEqual(dispatch("attachment_preview", body)[0], 502)
                    self.assertEqual(call.call_count, 2)
                    self.assertNotIn("private", str(logs.output))
            finally:
                server.task_dispatcher.shutdown()
                server.close()
                thread.join(5)


class Original(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.env = self.enterContext(patch.dict(os.environ, settings(temp), clear=True))
        self.enterContext(google())
        self.kit = Kit(self, temp)
        self.env.update(MAIL_MAX_AGE_DAYS="0", MAIL_EXCEPTIONS="false", MAIL_ATTACHMENT_ORIGINALS="true")
        self.g = sample_guard(("same.csv", CSV), ("same.csv", b"other,private\nitem,2"))
        self.detector = None
        self.enterContext(patch("guard.http.configured", side_effect=lambda **_: Guard(
            self.g.provider, Policy.from_env(), self.detector)))
        self.convert = self.enterContext(patch("guard.documents.convert", side_effect=parsed))
        self.msg = self.g.provider.messages["test"]

    def prepare(self):
        item = post("read", message_id="test")[1]["attachments"][0]
        args = dict(message_id="test", attachment_id=item["attachment_id"])
        self.assertEqual(post("attachment_preview", **args)[0], 404)
        self.assertNotIn("content_base64", str(post("attachments", message_id="test", include_inline_images=True)))
        return post("prepare_attachment", **args)

    def approve(self):
        status, request = self.prepare()
        self.assertEqual(status, 200)
        scope = self.kit.decide(request["user_code"])
        self.assertEqual(scope["size"], len(CSV))
        return dict(request_id=request["request_id"])

    def test_just_once_including_concurrent_replicas(self):
        key = self.approve()
        self.assertEqual(dispatch("attachment_status", json.dumps(key).encode(), local_id="other")[0], 404)
        self.env.update(MAIL_EXCEPTIONS="true")
        self.assertEqual(post("exception_status", **key)[0], 422)
        self.env.update(MAIL_EXCEPTIONS="false")
        self.g.provider.calls.clear()
        with self.kit.dropped_poll(self, key), ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: post("attachment_status", **key), range(8)))
        self.assertEqual(sum(status == 429 or payload == {"status": "consumed"} for status, payload in results), 7)
        self.assertEqual(post("attachment_status", **key), (200, {"status": "consumed"}))
        response, = [r for status, r in results if status == 200 and r["status"] == "completed"]
        self.assertEqual(base64.b64decode(response["attachment"]["content_base64"]), CSV)
        self.assertEqual(self.g.provider.calls, [("test", True)])
        self.assertNotIn("private", str(response))

    def test_lost_evaluation_never_refetches_or_releases_the_original(self):
        key = self.approve()
        self.g.provider.calls.clear()
        self.convert.reset_mock()
        self.kit.lose_evaluation(ConnectionResetError("private"))
        self.assertEqual(post("attachment_status", **key), (503, {"error": "approval_reevaluation_unavailable"}))
        self.assertEqual(self.kit.fetch.call_count, 2)
        self.assertFalse(self.g.provider.calls)
        self.convert.assert_not_called()

    def test_exhausted_poll_never_refetches_or_releases_the_original(self):
        key = self.approve()
        self.g.provider.calls.clear()
        self.convert.reset_mock()
        self.kit.fetch.reset_mock()
        self.kit.fetch.side_effect = TimeoutError()
        self.assertEqual(post("attachment_status", **key), (503, {"error": "approval_poll_unavailable"}))
        self.assertEqual([c.kwargs["data"] for c in self.kit.fetch.call_args_list], [None, None, None])
        self.assertFalse(self.g.provider.calls)
        self.convert.assert_not_called()

    def test_file_and_history_consent_cannot_cross_routes(self):
        self.env.update(MAIL_MAX_AGE_DAYS="60", MAIL_EXCEPTIONS="true")
        self.msg.date = datetime.now(timezone.utc).isoformat()
        key = self.approve()
        self.assertEqual(post("exception_status", **key)[0], 404)
        self.assertEqual(post("attachment_status", **key)[1]["status"], "completed")
        self.assertEqual(post("exception_status", **key)[0], 404)
        request = post("prepare_exception", **REQUEST)[1]
        self.kit.decide(request["user_code"])
        key = dict(request_id=request["request_id"])
        self.assertEqual(post("attachment_status", **key)[0], 404)
        approved = post("exception_status", **key)[1]
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(post("attachment_status", **key)[0], 404)
        self.assertEqual(post("attachment_status", request_id=approved["grant"]["grant_id"])[0], 404)

    def test_native_approval_binds_mode_and_reader_build(self):
        self.env["MAIL_CONVERTER_NATIVE"] = "true"
        for change in ("build", "mode", "none"):
            with self.subTest(change=change), patch.object(documents, "NATIVE_READER_SHA256", "1"*64), \
                    patch.dict(self.env):
                key = self.approve()
                if change == "build":
                    documents.NATIVE_READER_SHA256 = "2"*64
                elif change == "mode":
                    self.env.update(MAIL_CONVERTER_NATIVE="false", MAIL_CONVERTER_URL="https://example.org/convert")
                status, result = post("attachment_status", **key)
                if change == "none":
                    self.assertEqual(base64.b64decode(result["attachment"]["content_base64"]), CSV)
                else:
                    self.assertEqual(status, 404)
                    self.assertNotIn("content_base64", str(result))
                self.assertEqual(post("attachment_status", **key)[1]["status"], "consumed")

    def test_changed_bytes_scope_detector_and_expiry_never_release(self):
        for case in ("bytes", "sender", "policy", "attack", "outage", "expired", "converter", "mode", "quota"):
            with self.subTest(case=case), self.subTest(stage="claim"):
                with tempfile.TemporaryDirectory() as tmp, patch.dict(self.env, MAIL_APPROVAL_TRUST_DB=str(Path(tmp)/"db")):
                    self.kit = Kit(self, tmp)
                    self.msg.attachments[0].content = CSV
                    self.msg.sender = ""
                    self.detector = None
                    self.convert.side_effect = parsed
                    key = self.approve()
                    if case == "bytes":
                        self.msg.attachments[0].content = CSV.replace(b"40", b"41")
                    elif case == "sender":
                        self.msg.sender = "other@example.org"
                    elif case == "policy":
                        self.env["MAIL_MAX_CHARS"] = "1000"
                    elif case in ("attack", "outage"):
                        self.detector = Mock()
                        self.detector.attack.side_effect = [False, True if case == "attack" else TimeoutError("private")]
                    elif case == "converter":
                        self.convert.side_effect = TimeoutError("private")
                    elif case == "mode":
                        self.env.update(MAIL_CONVERTER_PACKAGES=tmp)
                    elif case == "quota":
                        self.env.update(MAIL_DAILY_BYTES="5", MAIL_QUOTA_DB=str(Path(tmp)/"quota"))
                    with patch("guard.http.logging.error"), patch("time.time", return_value=4000000000) if case == "expired" else nullcontext():
                        result = post("attachment_status", **key)
                    self.assertNotIn("content_base64", str(result))
                    self.assertNotIn("private", str(result))
                    self.env.pop("MAIL_DAILY_BYTES", None)
                    self.assertIn(post("attachment_status", **key)[1]["status"], ("expired", "consumed"))

    def test_no_approval_for_uninspected_or_sensitive_files(self):
        for name, data in [("a.zip", zipped({"a.csv": CSV})), ("a.png", b"image"), ("a.pdf", pdf("")),
                           ("a.csv", b"note,cost\nPassword reset,42"), ("a.csv", b"Parcel,PIN\nTR30192,459133")]:
            with self.subTest(name=name):
                self.msg.attachments[0] = Attachment(name, "application/octet-stream", data)
                self.assertEqual(self.prepare()[0], 404)
        self.kit.fetch.assert_not_called()
